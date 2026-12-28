import 'dart:async';
import 'dart:convert';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/foundation.dart' show TargetPlatform, defaultTargetPlatform, kIsWeb;
import 'package:flutter/services.dart' show MethodChannel;
import 'package:material_ui/material_ui.dart';

import '../models/dlp_models.dart';
import '../services/api_client.dart';
import '../services/platform_bridge_service.dart';
import '../services/url_launcher_helper.dart';
import '../services/ws_telemetry_service.dart';
import '../theme/sentinel_theme.dart';
import '../widgets/alert_detail_modal.dart';
import '../widgets/kernel_os_card.dart';
import '../widgets/risk_gauge.dart';
import '../widgets/risk_trend_chart.dart';
import 'alert_detail_screen.dart';

enum _NavSection { dashboard, alerts, security, vault, workflows, graph, copilot, analytics, devices, settings }

class _CopilotChatItem {
  final bool isUser;
  final String text;
  final List<String> highlights;
  final List<String> actions;
  final List<CopilotTaskItem> tasks;
  final Map<String, dynamic>? executed;
  final String provider;
  final String? model;

  const _CopilotChatItem({
    required this.isUser,
    required this.text,
    this.highlights = const [],
    this.actions = const [],
    this.tasks = const [],
    this.executed,
    this.provider = 'local_grounded',
    this.model,
  });
}

class DashboardScreen extends StatefulWidget {
  final DlpApiClient apiClient;
  final String username;
  final bool fcmReady;
  final bool isDarkTheme;
  final String themeAccent;
  final Future<void> Function(bool isDark, String accent)? onThemeChanged;
  final Future<void> Function() onLogout;
  final Duration scanStepDuration;

  const DashboardScreen({
    super.key,
    required this.apiClient,
    required this.username,
    required this.fcmReady,
    this.isDarkTheme = false,
    this.themeAccent = 'emerald',
    this.onThemeChanged,
    required this.onLogout,
    this.scanStepDuration = const Duration(milliseconds: 950),
  });

  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen> {
  _NavSection _section = _NavSection.dashboard;
  DashboardAnalytics? _analytics;
  List<AlertItem> _alerts = [];
  List<EndpointEventItem> _events = [];
  List<AuditLogItem> _auditLogs = [];
  List<FileScanReport> _scanHistory = [];
  List<LinkScanReport> _linkHistory = [];
  List<SystemScanReport> _systemHistory = [];
  List<QuarantineVaultItem> _vaultItems = [];
  List<WorkflowItem> _workflows = [];
  List<ThreatIntelIocItem> _iocs = [];
  List<UserProfile> _users = [];
  List<SecurityNotificationItem> _notifications = [];
  List<HoneyfileItem> _honeyfiles = [];
  PredictiveForecastSummary? _forecast;
  SimulationResultInfo? _simResult;
  String? _auditVerifyMsg;
  String _honeyDecoyType = 'confidential_doc';
  String _simScenario = 'insider_exfiltration';
  List<ProtectedFileItem> _protectedFiles = [];
  List<ImmutableBackupEntry> _immutableBackups = [];
  List<DataAccessLogEntry> _dataAccessLogs = [];
  TokenizeResult? _dpTokenResult;
  String? _dpDetokText;
  String? _dpVaultStatusMsg;
  String _dpSelectedDeviceId = '';
  bool _dpTokenizeOnOpen = true;
  bool _dpBlockCopy = true;
  bool _dpBusy = false;
  ActiveProtectionOverview? _activeOverview;
  String? _apStatusMsg;
  String _apAppName = 'sentineldlp_secure_viewer';
  int _exposureCount = 0;
  int _shadowAppCount = 0;
  String? _mfaSecretPreview;
  DeviceSummary? _thisDevice;
  String? _selfRemovingDeviceId;
  int _lastSeenNotifId = 0;
  PolicySettingsInfo? _policy;
  PairLinkInfo? _latestPairLink;
  FileScanReport? _latestScan;
  LinkScanReport? _latestLink;
  SystemScanReport? _latestSystemScan;
  CleanAndSecureReport? _latestClean;
  final List<_CopilotChatItem> _copilotHistory = [];
  final TextEditingController _linkController = TextEditingController();
  final TextEditingController _copilotController = TextEditingController();
  final TextEditingController _pairNameController = TextEditingController();
  final TextEditingController _iocValueController = TextEditingController();
  final TextEditingController _iocFamilyController = TextEditingController(text: 'Custom Mobile Block');
  final TextEditingController _newUserController = TextEditingController();
  final TextEditingController _newUserPassController = TextEditingController();
  final TextEditingController _currPassController = TextEditingController();
  final TextEditingController _nextPassController = TextEditingController();
  final TextEditingController _dpFileNameCtrl = TextEditingController(text: 'Confidential_Report.txt');
  final TextEditingController _dpContentCtrl = TextEditingController(text: 'CONFIDENTIAL: Aadhaar 799273987131 PAN ABCDE1234F');
  final TextEditingController _dpTokenizeCtrl = TextEditingController(text: 'Aadhaar 799273987131 Key sk-test1234567890abcdefghij');
  final TextEditingController _mfaCodeCtrl = TextEditingController();
  final TextEditingController _kernelFileCtrl = TextEditingController(text: 'exposed_kyc.txt');
  final TextEditingController _kernelIpCtrl = TextEditingController(text: '198.51.100.77');
  final TextEditingController _driveFolderCtrl = TextEditingController();
  KernelOsPostureInfo? _kernelPosture;
  KernelLiveTelemetryInfo? _kernelLive;
  String? _kernelStatusMsg;
  bool _kernelBusy = false;
  String _pairDeviceType = 'Phone';
  String _pairOsPlatform = 'Android';
  String _iocType = 'domain';
  String _graphFilter = 'all';
  String _targetScanDeviceId = '';
  String _scanDetailTab = 'files';
  bool _includeUserDirs = true;
  bool _autoQuarantineSys = true;
  bool _scanningLink = false;
  bool _scanningFile = false;
  bool _scanningSystem = false;
  int _scanPct = 0;
  int _scanStage = -1;
  bool _cleaningSystem = false;
  int _cleanPct = 0;
  int _cleanStage = -1;
  bool _removingUnwanted = false;
  RemoveUnwantedReport? _latestUnwanted;
  bool _copilotBusy = false;
  bool _syncingIntel = false;
  String? _selectedSeverity;
  bool _loading = true;
  String? _error;
  DateTime? _lastUpdated;
  Timer? _pollTimer;
  final WsTelemetryService _wsService = WsTelemetryService();
  bool _wsConnected = false;
  bool _protectionEnabled = true;
  bool _powerBusy = false;
  int _dismissedBannerId = 0;
  Map<String, dynamic> _apkStatus = const {};
  Map<String, dynamic> _tlsStatus = const {};
  Map<String, dynamic> _browserExtStatus = const {};
  final PlatformBridgeService _bridge = PlatformBridgeService();
  Map<String, dynamic> _permStatus = const {};
  Map<String, dynamic> _btStatus = const {};
  String _btRelayMsg = '';
  Map<String, dynamic> _networkDefense = const {};
  bool _netDefBusy = false;
  Map<String, dynamic> _hostDrives = const {};
  bool _driveFolderBusy = false;
  int _silentPollTick = 0;
  final Set<int> _selectedAlertIds = {};
  final Set<String> _selectedDeviceIds = {};
  final Set<String> _selectedUnwantedPaths = {};
  final Set<String> _selectedWorkflowIds = {};

  @override
  void initState() {
    super.initState();
    _loadData();
    _loadPlatformCapabilities();
    _enrollAndVerifyThisDevice();
    _startLiveWebSocket();
    _pollTimer = Timer.periodic(const Duration(seconds: 15), (_) => _loadData(silent: true));
  }

  Future<void> _loadPlatformCapabilities() async {
    final perm = await _bridge.getPermissionStatus();
    final bt = await _bridge.getBluetoothStatus();
    if (!mounted) return;
    setState(() {
      _permStatus = perm;
      _btStatus = bt;
    });
  }

  void _startLiveWebSocket() {
    final tok = widget.apiClient.accessToken;
    if (tok == null || tok.isEmpty || !widget.apiClient.usesDefaultHttp) return;
    _wsService.start(
      baseUrl: widget.apiClient.baseUrl,
      token: tok,
      onConnectionChanged: (connected) {
        if (!mounted) return;
        setState(() => _wsConnected = connected);
      },
      onTelemetryUpdate: (kind, detail) {
        if (!mounted) return;
        if (kind == 'virus_attack' ||
            kind == 'protection_power_changed' ||
            kind == 'duplicate_device_blocked' ||
            kind == 'device_connected' ||
            kind == 'agent_enrolled' ||
            kind == 'user_login') {
          final isCrit = kind == 'virus_attack';
          final isWarn = kind == 'duplicate_device_blocked' ||
              (kind == 'protection_power_changed' && detail.contains('OFF'));
          final prefix = isCrit
              ? 'LIVE VIRUS ATTACK ALERT'
              : (kind == 'protection_power_changed'
                  ? 'Protection Mode'
                  : (isWarn
                  ? 'Duplicate Device Blocked'
                  : (kind == 'user_login' ? 'Signed In' : 'Device Connected & Secure')));
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              backgroundColor: isCrit
                  ? SentinelColors.critical
                  : (isWarn ? const Color(0xFF92400E) : const Color(0xFF064E3B)),
              duration: Duration(seconds: isCrit ? 6 : 4),
              content: Text(
                '$prefix: ${detail.isEmpty ? "Check Security Notifications" : detail}',
                style: const TextStyle(color: Colors.white, fontWeight: FontWeight.bold),
              ),
              action: SnackBarAction(
                label: 'Notifications',
                textColor: SentinelColors.cyan,
                onPressed: _openNotificationsDialog,
              ),
            ),
          );
        }
        _loadData(silent: true);
      },
    );
  }

  static const MethodChannel _deviceInfoChannel = MethodChannel('com.aidlp.ai_dlp_mobile/device_info');

  Future<void> _enrollAndVerifyThisDevice() async {
    try {
      final isMobilePlatform =
          defaultTargetPlatform == TargetPlatform.android || defaultTargetPlatform == TargetPlatform.iOS;
      final pairedQueryId = Uri.base.queryParameters['device_id']?.trim() ?? '';
      final namedQuery = Uri.base.queryParameters['device_name']?.trim() ?? '';
      if (kIsWeb && !isMobilePlatform && pairedQueryId.isEmpty) {
        // Desktop browsers previewing Flutter Web should not impersonate a mobile phone device entry.
        return;
      }
      var platformLabel = kIsWeb
          ? (defaultTargetPlatform == TargetPlatform.iOS ? 'iOS Web (Phone)' : 'Android Web (Phone)')
          : 'Android (Mobile App)';
      var resolvedName = namedQuery.isNotEmpty ? namedQuery : '${widget.username} Phone';
      var resolvedModel = namedQuery;
      var resolvedBrand = '';
      if (!kIsWeb) {
        try {
          final info = await _deviceInfoChannel.invokeMapMethod<String, dynamic>('getDeviceInfo');
          if (info != null) {
            final hwName = (info['device_name'] ?? '').toString().trim();
            final hwBrand = (info['brand'] ?? info['manufacturer'] ?? '').toString().trim();
            final hwMfg = (info['manufacturer'] ?? '').toString().trim();
            final hwModel = (info['model'] ?? '').toString().trim();
            final osVer = (info['os_version'] ?? '').toString().trim();
            if (hwBrand.isNotEmpty) {
              resolvedBrand = hwBrand[0].toUpperCase() + hwBrand.substring(1);
            }
            if (osVer.isNotEmpty) {
              platformLabel = 'Android $osVer (Mobile App)';
            }
            if (hwModel.isNotEmpty) {
              resolvedModel = (hwMfg.isNotEmpty && !hwModel.toLowerCase().contains(hwMfg.toLowerCase()))
                  ? '$hwMfg $hwModel'
                  : hwModel;
            }
            if (hwName.isNotEmpty) {
              resolvedName = hwName;
            } else if (resolvedModel.isNotEmpty) {
              resolvedName = resolvedModel;
            }
          }
        } catch (_) {
          // Safe fallback in widget tests or platforms without native channel
        }
      }
      final deviceId = pairedQueryId.isNotEmpty
          ? pairedQueryId
          : 'MOBILE-${widget.username.toUpperCase()}-${kIsWeb ? 'PHONE' : 'ANDROID'}';
      final dev = await widget.apiClient.enrollCurrentDevice(
        deviceId: deviceId,
        deviceName: resolvedName,
        ownerUsername: widget.username,
        osPlatform: platformLabel,
        deviceBrand: resolvedBrand,
        deviceModel: resolvedModel,
        deviceCategory: 'Phone',
      );
      if (!mounted) return;
      setState(() => _thisDevice = dev);
      _wsService.attachDevice(dev.deviceId);
      unawaited(
        widget.apiClient
            .sendBrowserHeartbeat(
              extensionId: dev.deviceId,
              browserName: kIsWeb ? 'Mobile Browser Upload Guard' : 'Android Mobile App Upload Guard',
              lastPageHost: Uri.tryParse(widget.apiClient.baseUrl)?.host ?? 'localhost',
            )
            .catchError((_) {}),
      );
      await _loadData(silent: true);
    } catch (_) {
      // Non-fatal in mock/offline environments
    }
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    unawaited(_wsService.dispose());
    _linkController.dispose();
    _copilotController.dispose();
    _pairNameController.dispose();
    _iocValueController.dispose();
    _iocFamilyController.dispose();
    _newUserController.dispose();
    _newUserPassController.dispose();
    _kernelFileCtrl.dispose();
    _kernelIpCtrl.dispose();
    _driveFolderCtrl.dispose();
    _currPassController.dispose();
    _nextPassController.dispose();
    _dpFileNameCtrl.dispose();
    _dpContentCtrl.dispose();
    _dpTokenizeCtrl.dispose();
    _mfaCodeCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadData({bool silent = false, bool showFeedback = false}) async {
    if (!silent && mounted) {
      setState(() {
        _loading = true;
        _error = null;
      });
    }
    try {
      if (silent) {
        _silentPollTick++;
      }
      final fullSync = !silent || showFeedback || _analytics == null || (_silentPollTick % 3 == 0);
      final results = await Future.wait([
        widget.apiClient.fetchDashboardAnalytics(),
        widget.apiClient.fetchAlerts(severity: _selectedSeverity),
        widget.apiClient.fetchEvents(limit: 40),
        fullSync ? widget.apiClient.fetchAuditLogs(limit: 40) : Future.value(_auditLogs),
        fullSync ? widget.apiClient.fetchScanHistory(limit: 20).catchError((_) => <FileScanReport>[]) : Future.value(_scanHistory),
        fullSync ? widget.apiClient.fetchLinkHistory(limit: 15).catchError((_) => <LinkScanReport>[]) : Future.value(_linkHistory),
        fullSync ? widget.apiClient.fetchQuarantineVault().catchError((_) => <QuarantineVaultItem>[]) : Future.value(_vaultItems),
        fullSync ? widget.apiClient.fetchSystemHistory(limit: 10).catchError((_) => <SystemScanReport>[]) : Future.value(_systemHistory),
        fullSync ? widget.apiClient.fetchWorkflows().catchError((_) => <WorkflowItem>[]) : Future.value(_workflows),
        fullSync ? widget.apiClient.fetchThreatIntelIocs().catchError((_) => <ThreatIntelIocItem>[]) : Future.value(_iocs),
        fullSync ? widget.apiClient.fetchPolicySettings().then<PolicySettingsInfo?>((v) => v).catchError((_) => null) : Future.value(_policy),
        fullSync ? widget.apiClient.fetchUsers().catchError((_) => <UserProfile>[]) : Future.value(_users),
        widget.apiClient.fetchNotifications(limit: 25).catchError((_) => <SecurityNotificationItem>[]),
        fullSync ? widget.apiClient.fetchHoneyfiles().catchError((_) => <HoneyfileItem>[]) : Future.value(_honeyfiles),
        fullSync ? widget.apiClient.fetchPredictiveForecast().then<PredictiveForecastSummary?>((v) => v).catchError((_) => null) : Future.value(_forecast),
        fullSync ? widget.apiClient.fetchProtectedFiles().catchError((_) => <ProtectedFileItem>[]) : Future.value(_protectedFiles),
        fullSync ? widget.apiClient.fetchImmutableBackups().catchError((_) => <ImmutableBackupEntry>[]) : Future.value(_immutableBackups),
        fullSync ? widget.apiClient.fetchDataAccessLogs().catchError((_) => <DataAccessLogEntry>[]) : Future.value(_dataAccessLogs),
        fullSync ? widget.apiClient.fetchActiveProtectionOverview().then<ActiveProtectionOverview?>((v) => v).catchError((_) => null) : Future.value(_activeOverview),
        fullSync ? widget.apiClient.fetchExposureCount().catchError((_) => 0) : Future.value(_exposureCount),
        fullSync ? widget.apiClient.fetchShadowAppCount().catchError((_) => 0) : Future.value(_shadowAppCount),
        fullSync ? widget.apiClient.fetchKernelOsPosture().then<KernelOsPostureInfo?>((v) => v).catchError((_) => null) : Future.value(_kernelPosture),
        widget.apiClient.fetchKernelLiveTelemetry().then<KernelLiveTelemetryInfo?>((v) => v).catchError((_) => null),
        fullSync ? widget.apiClient.fetchMobileApkStatus().catchError((_) => <String, dynamic>{}) : Future.value(_apkStatus),
        fullSync ? widget.apiClient.fetchTlsStatus().catchError((_) => <String, dynamic>{}) : Future.value(_tlsStatus),
        fullSync ? widget.apiClient.fetchBrowserExtensionStatus().catchError((_) => <String, dynamic>{}) : Future.value(_browserExtStatus),
        widget.apiClient.fetchSystemPower().catchError((_) => _protectionEnabled),
        widget.apiClient.fetchNetworkDefense().catchError((_) => <String, dynamic>{}),
        (fullSync || _section == _NavSection.devices)
            ? widget.apiClient.fetchHostDrivesAndUsb().catchError((_) => <String, dynamic>{})
            : Future.value(_hostDrives),
      ]);
      if (!mounted) return;
      final fetchedNotifs = results[12] as List<SecurityNotificationItem>;
      SecurityNotificationItem? newUnread;
      final unread = fetchedNotifs.where((n) => !n.isRead).toList();
      if (unread.isNotEmpty && unread.first.id > _lastSeenNotifId) {
        newUnread = unread.firstWhere(
          (n) => _thisDevice != null && n.deviceId == _thisDevice!.deviceId,
          orElse: () => unread.first,
        );
        _lastSeenNotifId = unread.first.id;
      }
      setState(() {
        _analytics = results[0] as DashboardAnalytics;
        _alerts = results[1] as List<AlertItem>;
        _events = results[2] as List<EndpointEventItem>;
        _auditLogs = results[3] as List<AuditLogItem>;
        _scanHistory = results[4] as List<FileScanReport>;
        _linkHistory = results[5] as List<LinkScanReport>;
        _vaultItems = results[6] as List<QuarantineVaultItem>;
        _systemHistory = results[7] as List<SystemScanReport>;
        _workflows = results[8] as List<WorkflowItem>;
        _iocs = results[9] as List<ThreatIntelIocItem>;
        _policy = results[10] as PolicySettingsInfo?;
        _users = results[11] as List<UserProfile>;
        _notifications = fetchedNotifs;
        _honeyfiles = results[13] as List<HoneyfileItem>;
        _forecast = results[14] as PredictiveForecastSummary?;
        _protectedFiles = results[15] as List<ProtectedFileItem>;
        _immutableBackups = results[16] as List<ImmutableBackupEntry>;
        _dataAccessLogs = results[17] as List<DataAccessLogEntry>;
        _activeOverview = results[18] as ActiveProtectionOverview?;
        _exposureCount = results[19] as int;
        _shadowAppCount = results[20] as int;
        _kernelPosture = results[21] as KernelOsPostureInfo?;
        _kernelLive = results[22] as KernelLiveTelemetryInfo?;
        _apkStatus = results[23] as Map<String, dynamic>;
        _tlsStatus = results[24] as Map<String, dynamic>;
        _browserExtStatus = results[25] as Map<String, dynamic>;
        _protectionEnabled = results[26] as bool;
        _networkDefense = results[27] as Map<String, dynamic>;
        _hostDrives = results[28] as Map<String, dynamic>;
        final devs = _analytics?.devices ?? [];
        if (_latestPairLink != null && devs.any((d) => d.deviceId == _latestPairLink!.deviceId)) {
          _latestPairLink = null;
        }
        if (_thisDevice != null &&
            _thisDevice!.deviceId != _selfRemovingDeviceId &&
            devs.every((d) => d.deviceId != _thisDevice!.deviceId)) {
          _thisDevice = null;
          _pollTimer?.cancel();
          Future.microtask(() async {
            if (mounted) {
              ScaffoldMessenger.of(context).showSnackBar(
                const SnackBar(content: Text('This device was removed from SentinelDLP Inventory.')),
              );
              await widget.onLogout();
            }
          });
          return;
        }
        if (_dpSelectedDeviceId.isEmpty && devs.isNotEmpty) {
          _dpSelectedDeviceId = devs.first.deviceId;
        }
        _lastUpdated = DateTime.now();
        _loading = false;
        _error = null;
      });
      if (showFeedback && mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(duration: Duration(seconds: 2), content: Text('Telemetry synced with SentinelDLP backend.')),
        );
      }
      if (newUnread != null && mounted) {
        final notif = newUnread;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            duration: Duration(seconds: notif.severity == 'safe' ? 3 : 6),
            backgroundColor: notif.severity == 'safe' ? const Color(0xFF064E3B) : SentinelColors.critical,
            content: Text(
              '${notif.title} • ${notif.message}',
              style: const TextStyle(color: Colors.white, fontWeight: FontWeight.w600),
            ),
            action: SnackBarAction(
              label: 'Details',
              textColor: SentinelColors.cyan,
              onPressed: _openNotificationsDialog,
            ),
          ),
        );
      }
    } on ApiException catch (err) {
      if (err.statusCode == 401) {
        await widget.onLogout();
        return;
      }
      if (mounted) {
        setState(() {
          _loading = false;
          _error = err.message;
        });
      }
    } catch (_) {
      if (mounted) {
        setState(() {
          _loading = false;
          _error = 'Unable to connect to SentinelDLP backend.';
        });
      }
    }
  }

  Future<void> _openNotificationsDialog() async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: SentinelColors.surface,
        title: Row(
          children: [
            const Icon(Icons.shield_outlined, color: SentinelColors.safe),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                'Device & Security Notifications (${_notifications.length})',
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontSize: 15),
              ),
            ),
          ],
        ),
        content: SizedBox(
          width: 440,
          child: _notifications.isEmpty
              ? const Text('No security notifications yet. Connecting a device triggers automatic security verification.')
              : SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      for (final n in _notifications.take(12))
                        Container(
                          width: double.infinity,
                          margin: const EdgeInsets.only(bottom: 10),
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: SentinelColors.bg,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(
                              color: n.severity == 'safe' ? SentinelColors.safe : SentinelColors.critical,
                            ),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                n.title,
                                style: TextStyle(
                                  fontWeight: FontWeight.bold,
                                  fontSize: 13,
                                  color: n.severity == 'safe' ? SentinelColors.safe : SentinelColors.critical,
                                ),
                              ),
                              const SizedBox(height: 4),
                              Text(n.message, style: const TextStyle(fontSize: 12)),
                              if (n.checks.isNotEmpty) ...[
                                const SizedBox(height: 6),
                                Wrap(
                                  spacing: 6,
                                  runSpacing: 4,
                                  children: [
                                    for (final c in n.checks)
                                      _PillBadge(c, SentinelColors.cyan),
                                  ],
                                ),
                              ],
                              const SizedBox(height: 4),
                              Text(
                                '${n.deviceId} • ${_shortTime(n.createdAt)}',
                                style: TextStyle(fontSize: 10, color: SentinelColors.textMuted),
                              ),
                            ],
                          ),
                        ),
                    ],
                  ),
                ),
        ),
        actions: [
          if (_notifications.any((n) => !n.isRead))
            TextButton(
              onPressed: () async {
                Navigator.of(ctx).pop();
                await widget.apiClient.markAllNotificationsRead().catchError((_) {});
                await _loadData(silent: true);
              },
              child: const Text('Mark All Read'),
            ),
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Close'),
          ),
        ],
      ),
    );
  }

  Future<void> _openWebsite() async {
    final base = widget.apiClient.baseUrl.replaceAll(RegExp(r'/+$'), '');
    final siteUrl = '$base/site/';
    final opened = await openExternalWebUrl(siteUrl);
    if (!opened && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('AstraSentinex Website: $siteUrl')),
      );
    }
  }

  Widget _buildConnectedSecurityCard() {
    final d = _thisDevice;
    final unread = _notifications.where((n) => !n.isRead).length;
    final isSec = d?.isSecure ?? true;
    final srv = (d != null && d.connectedServer.isNotEmpty) ? d.connectedServer : widget.apiClient.baseUrl;
    final ip = (d != null && d.clientIp.isNotEmpty) ? d.clientIp : 'Active Session';
    final accent = isSec ? SentinelColors.safe : SentinelColors.critical;
    return AnimatedContainer(
      duration: const Duration(milliseconds: 260),
      curve: Curves.easeOutCubic,
      margin: const EdgeInsets.only(bottom: 14),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: SentinelColors.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: accent.withValues(alpha: 0.55)),
        gradient: LinearGradient(
          colors: [accent.withValues(alpha: 0.14), SentinelColors.surface],
        ),
        boxShadow: [
          BoxShadow(
            color: accent.withValues(alpha: 0.14),
            blurRadius: 16,
            offset: const Offset(0, 4),
          ),
        ],
      ),
      child: Row(
        children: [
          Container(
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: accent.withValues(alpha: 0.18),
              borderRadius: BorderRadius.circular(10),
            ),
            child: Icon(
              isSec ? Icons.verified_user_rounded : Icons.gpp_maybe_rounded,
              color: accent,
              size: 24,
            ),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  isSec
                      ? 'Device Connected & Verified SECURE'
                      : 'Device Security Alert (${d?.securityStatus ?? "CHECK"})',
                  style: TextStyle(fontWeight: FontWeight.bold, fontSize: 13, color: accent),
                ),
                const SizedBox(height: 3),
                Text(
                  'Connected Server: $srv • Endpoint IP: $ip • Critical Threats: ${d?.criticalAlertCount ?? 0}',
                  style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                ),
              ],
            ),
          ),
          const SizedBox(width: 8),
          OutlinedButton.icon(
            onPressed: _openNotificationsDialog,
            icon: const Icon(Icons.notifications_active_outlined, size: 16),
            label: Text(unread > 0 ? '$unread New' : 'Alerts'),
          ),
        ],
      ),
    );
  }

  Future<void> _openAlert(int alertId, {required bool isDesktop}) async {
    if (isDesktop) {
      await showAlertDetailsDialog(
        context: context,
        apiClient: widget.apiClient,
        alertId: alertId,
        onUpdated: () => _loadData(silent: true),
      );
    } else {
      await Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => AlertDetailScreen(apiClient: widget.apiClient, alertId: alertId),
        ),
      );
    }
    await _loadData(silent: true);
  }

  Future<void> _quickSimulateBlock(int alertId) async {
    try {
      await widget.apiClient.performAlertAction(
        alertId: alertId,
        action: 'simulate_block',
      );
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Alert #$alertId moved to quarantine and logged.')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Failed: $err')));
      }
    }
  }

  Future<void> _toggleDeviceAuthorization(DeviceSummary device) async {
    final nextStatus = device.status == 'authorized' ? 'revoked' : 'authorized';
    try {
      await widget.apiClient.updateDeviceStatus(
        deviceId: device.deviceId,
        status: nextStatus,
      );
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Device ${device.deviceId} is now ${nextStatus.toUpperCase()}.')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Failed: $err')));
      }
    }
  }

  Future<void> _cleanupHistory(String scope) async {
    try {
      final res = await widget.apiClient.cleanupHistory(scope);
      if (scope == 'all' || scope == 'file_scans') {
        _latestScan = null;
      }
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(res.message)),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Cleanup failed: $err')));
      }
    }
  }

  Future<void> _runSampleThreatScan(String fileName, String payload) async {
    try {
      final scanDevId = _targetScanDeviceId.isNotEmpty ? _targetScanDeviceId : (_thisDevice?.deviceId ?? '');
      final report = await widget.apiClient.scanFileBytes(
        fileName: fileName,
        bytes: utf8.encode(payload),
        deviceId: scanDevId,
      );
      if (!mounted) return;
      setState(() => _latestScan = report);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('${report.verdict.toUpperCase()} (${report.threatScore}/100) • ${report.threatCategory}')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Scan failed: $err')));
      }
    }
  }

  Future<void> _pickAndScanRealFile() async {
    if (_scanningFile) return;
    try {
      final XFile? picked = await openFile();
      if (picked == null) return;
      final bytes = await picked.readAsBytes();
      if (bytes.isEmpty) {
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(content: Text('Selected file is empty or unreadable.')),
          );
        }
        return;
      }
      if (bytes.length > 10 * 1024 * 1024) {
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(content: Text('Max allowed scan size is 10 MB.')),
          );
        }
        return;
      }
      if (mounted) setState(() => _scanningFile = true);
      final scanDevId = _targetScanDeviceId.isNotEmpty ? _targetScanDeviceId : (_thisDevice?.deviceId ?? '');
      final report = await widget.apiClient.scanFileBytes(
        fileName: picked.name,
        bytes: bytes,
        deviceId: scanDevId,
      );
      if (!mounted) return;
      setState(() => _latestScan = report);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            '${report.fileName}: ${report.verdict.toUpperCase()} (${report.threatScore}/100) • ${report.threatCategory}',
          ),
        ),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('File scan failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _scanningFile = false);
    }
  }

  Future<void> _runLinkScan() async {
    final url = _linkController.text.trim();
    if (url.isEmpty || _scanningLink) return;
    setState(() => _scanningLink = true);
    try {
      final scanDevId = _targetScanDeviceId.isNotEmpty ? _targetScanDeviceId : (_thisDevice?.deviceId ?? '');
      final report = await widget.apiClient.scanLink(url, deviceId: scanDevId);
      if (!mounted) return;
      setState(() {
        _latestLink = report;
        _linkController.clear();
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('${report.verdict.toUpperCase()} (${report.threatScore}/100) • ${report.host}')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Link scan failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _scanningLink = false);
    }
  }

  Future<void> _runSystemScan() async {
    if (_scanningSystem || _cleaningSystem) return;
    setState(() {
      _scanningSystem = true;
      _latestUnwanted = null;
      _latestClean = null;
      _scanPct = 8;
      _scanStage = 0;
    });

    final stages = <(int, int)>[
      (24, 1),
      (46, 2),
      (68, 3),
      (88, 4),
      (95, 4),
    ];

    Future<void> paceSweep() async {
      for (final step in stages) {
        await Future<void>.delayed(widget.scanStepDuration);
        if (!mounted || !_scanningSystem) return;
        setState(() {
          _scanPct = step.$1;
          _scanStage = step.$2;
        });
      }
    }

    try {
      final apiFuture = widget.apiClient.runSystemScan(
        deviceId: _targetScanDeviceId,
        autoQuarantine: _autoQuarantineSys,
        includeUserDirs: _includeUserDirs,
      );
      await Future.wait<dynamic>([apiFuture, paceSweep()]);
      final res = await apiFuture;
      if (!mounted) return;
      setState(() {
        _scanPct = 100;
        _scanStage = 5;
        _latestSystemScan = res;
      });
      final msg = res.scanOrigin == 'pending_agent'
          ? 'Remote scan #${res.pendingCommandId} queued for ${res.targetDeviceId}. Waiting for endpoint agent...'
          : 'Sweep: ${res.verdict.toUpperCase()} • Health ${res.healthScore}/100 • Viruses: ${res.virusesFound} • Apps: ${res.applicationsAudited} • Unwanted: ${res.unwantedFilesFound}';
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('System scan failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _scanningSystem = false);
    }
  }

  Future<void> _removeUnwantedFiles({List<String>? paths}) async {
    if (_removingUnwanted) return;
    setState(() => _removingUnwanted = true);
    try {
      final res = await widget.apiClient.removeUnwantedFiles(
        deviceId: _targetScanDeviceId,
        paths: paths,
        includeUserDirs: _includeUserDirs,
      );
      if (!mounted) return;
      setState(() => _latestUnwanted = res);
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(res.message)));
      if (res.pendingCommandId == null && res.removedCount > 0) {
        final refreshed = await widget.apiClient.runSystemScan(
          deviceId: _targetScanDeviceId,
          autoQuarantine: _autoQuarantineSys,
          includeUserDirs: _includeUserDirs,
        );
        if (mounted) setState(() => _latestSystemScan = refreshed);
      }
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Cleanup failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _removingUnwanted = false);
    }
  }

  Future<void> _toggleWorkflow(WorkflowItem wf, bool nextVal) async {
    try {
      await widget.apiClient.toggleWorkflow(wf.id, nextVal);
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('${wf.name} ${nextVal ? "enabled" : "disabled"}.')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Workflow toggle failed: $err')));
      }
    }
  }

  Future<void> _syncThreatIntel() async {
    if (_syncingIntel) return;
    setState(() => _syncingIntel = true);
    try {
      final res = await widget.apiClient.syncThreatIntel();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('${res.message} (Total IOCs: ${res.totalIocs})')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Sync failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _syncingIntel = false);
    }
  }

  Future<void> _addCustomIoc() async {
    final val = _iocValueController.text.trim();
    if (val.isEmpty) return;
    try {
      await widget.apiClient.addThreatIntelIoc(
        iocType: _iocType,
        iocValue: val,
        malwareFamily: _iocFamilyController.text.trim().isEmpty
            ? 'Custom Admin Block'
            : _iocFamilyController.text.trim(),
      );
      if (!mounted) return;
      _iocValueController.clear();
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Custom IOC blocked.')));
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Add IOC failed: $err')));
      }
    }
  }

  Future<void> _deleteIoc(int id) async {
    try {
      await widget.apiClient.deleteThreatIntelIoc(id);
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('IOC removed.')));
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Remove IOC failed: $err')));
      }
    }
  }

  Future<void> _generatePairLink() async {
    final name = _pairNameController.text.trim();
    if (name.isEmpty) return;
    try {
      final link = await widget.apiClient.createPairLink(
        deviceType: _pairDeviceType,
        deviceName: name,
        ownerUsername: widget.username,
        osPlatform: _pairOsPlatform,
      );
      if (!mounted) return;
      setState(() {
        _latestPairLink = link;
        _pairNameController.clear();
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Pairing link ready for ${link.deviceName}')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Pair failed: $err')));
      }
    }
  }

  bool _isDesktopEndpoint(DeviceSummary dev) {
    final blob = '${dev.deviceCategory} ${dev.osPlatform} ${dev.deviceId}'.toLowerCase();
    return !blob.contains('phone') &&
        !blob.contains('tablet') &&
        !blob.contains('android') &&
        !blob.contains('ios') &&
        !blob.contains('ipad') &&
        !blob.contains('mobile');
  }

  Future<void> _sendSignedDeviceCommand(
    DeviceSummary dev,
    String commandType, {
    String? filePath,
    bool block = true,
    bool isolate = true,
  }) async {
    try {
      final res = await widget.apiClient.issueRemoteCommand(
        deviceId: dev.deviceId,
        commandType: commandType,
        filePath: filePath,
        block: block,
        isolate: isolate,
        reason: 'Flutter console $commandType',
      );
      if (!mounted) return;
      final ws = res['delivered_over_ws'] == true ? 'WSS' : 'queued';
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Signed $commandType #${res['command_id']} ($ws) -> ${dev.deviceId}'),
        ),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Command failed: $err')),
        );
      }
    }
  }

  Future<void> _promptRemoteQuarantineFile(DeviceSummary dev) async {
    final ctrl = TextEditingController();
    final path = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: SentinelColors.surface,
        title: const Text('Remote Quarantine File'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'Protected file path on host agent',
            border: OutlineInputBorder(),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Cancel')),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(ctrl.text.trim()),
            child: const Text('Quarantine'),
          ),
        ],
      ),
    );
    ctrl.dispose();
    if (path == null || path.isEmpty) return;
    await _sendSignedDeviceCommand(dev, 'quarantine_file', filePath: path);
  }

  Future<void> _promptRenameDevice(DeviceSummary dev) async {
    final ctrl = TextEditingController(text: dev.deviceName ?? dev.deviceId);
    final nextName = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: SentinelColors.surface,
        title: const Text('Rename Device'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'Device Name (e.g. Vivo V17)',
            border: OutlineInputBorder(),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Cancel')),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(ctrl.text.trim()),
            child: const Text('Save Name'),
          ),
        ],
      ),
    );
    ctrl.dispose();
    if (nextName == null || nextName.isEmpty) return;
    try {
      final updated = await widget.apiClient.renameDevice(dev.deviceId, nextName);
      if (!mounted) return;
      if (_thisDevice?.deviceId == dev.deviceId) {
        _thisDevice = updated;
      }
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Device identified as ${updated.deviceName ?? updated.deviceId}')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Rename failed: $err')));
      }
    }
  }

  Future<void> _deleteDevice(DeviceSummary dev) async {
    try {
      _selfRemovingDeviceId = dev.deviceId;
      await widget.apiClient.deleteDevice(dev.deviceId);
      if (!mounted) return;
      if (_thisDevice?.deviceId == dev.deviceId) {
        _thisDevice = null;
      }
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Removed ${dev.deviceId}')));
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Delete failed: $err')));
      }
    }
  }

  Future<void> _killProcess(int pid) async {
    try {
      await widget.apiClient.preventProcess(pid);
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Terminated PID $pid')));
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Kill failed: $err')));
      }
    }
  }

  Future<void> _createTeamUser() async {
    final uname = _newUserController.text.trim();
    final pass = _newUserPassController.text;
    if (uname.length < 3 || pass.length < 4) return;
    try {
      await widget.apiClient.createUser(username: uname, password: pass);
      if (!mounted) return;
      _newUserController.clear();
      _newUserPassController.clear();
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('User $uname created.')));
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Create user failed: $err')));
      }
    }
  }

  Future<void> _changePassword() async {
    if (_currPassController.text.isEmpty || _nextPassController.text.length < 4) return;
    try {
      await widget.apiClient.changePassword(
        currentPassword: _currPassController.text,
        newPassword: _nextPassController.text,
      );
      if (!mounted) return;
      _currPassController.clear();
      _nextPassController.clear();
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Password updated.')));
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Password update failed: $err')));
      }
    }
  }

  Future<void> _runCleanAndSecure() async {
    if (_cleaningSystem || _scanningSystem) return;
    setState(() {
      _cleaningSystem = true;
      _cleanPct = 14;
      _cleanStage = 0;
    });

    final cleanSteps = <(int, int)>[
      (36, 1),
      (64, 2),
      (90, 3),
    ];

    Future<void> paceClean() async {
      for (final step in cleanSteps) {
        await Future<void>.delayed(widget.scanStepDuration);
        if (!mounted || !_cleaningSystem) return;
        setState(() {
          _cleanPct = step.$1;
          _cleanStage = step.$2;
        });
      }
    }

    try {
      final apiFuture = widget.apiClient.cleanAndSecureSystem(
        deviceId: _targetScanDeviceId,
        includeUserDirs: _includeUserDirs,
      );
      await Future.wait<dynamic>([apiFuture, paceClean()]);
      final res = await apiFuture;
      if (!mounted) return;
      setState(() {
        _cleanPct = 100;
        _cleanStage = 4;
        _latestClean = res;
      });
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(res.statusMessage)),
      );
      final refreshed = await widget.apiClient.runSystemScan(
        deviceId: _targetScanDeviceId,
        autoQuarantine: _autoQuarantineSys,
        includeUserDirs: _includeUserDirs,
      );
      if (mounted) setState(() => _latestSystemScan = refreshed);
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Clean failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _cleaningSystem = false);
    }
  }

  Future<void> _restoreVaultFile(String fileName) async {
    try {
      await widget.apiClient.restoreVaultFile(fileName);
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Restored $fileName')));
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Restore failed: $err')));
      }
    }
  }

  Future<void> _deleteVaultFile(String fileName) async {
    try {
      await widget.apiClient.deleteVaultFile(fileName);
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Deleted $fileName permanently')));
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Delete failed: $err')));
      }
    }
  }

  Future<void> _askCopilot(String question, {bool executeTask = false}) async {
    final trimmed = question.trim();
    if (trimmed.isEmpty || _copilotBusy) return;
    setState(() {
      _copilotBusy = true;
      _copilotHistory.add(_CopilotChatItem(
        isUser: true,
        text: executeTask ? '$trimmed [Run Task]' : trimmed,
      ));
      if (!executeTask) _copilotController.clear();
    });
    try {
      final scanDevId = _targetScanDeviceId.isNotEmpty ? _targetScanDeviceId : (_thisDevice?.deviceId ?? '');
      final res = await widget.apiClient.askCopilot(
        trimmed,
        executeTask: executeTask,
        deviceId: scanDevId.isEmpty ? null : scanDevId,
      );
      if (!mounted) return;
      setState(() {
        _copilotHistory.add(
          _CopilotChatItem(
            isUser: false,
            text: res.answer,
            highlights: res.highlights,
            actions: res.recommendedActions,
            tasks: res.tasks,
            executed: res.executed,
            provider: res.provider,
            model: res.model,
          ),
        );
      });
      if (res.executed != null && res.executed!['ok'] == true) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Task executed: ${res.executed!['summary'] ?? res.executed!['task_id']}')),
        );
        await _loadData(silent: true);
      }
    } catch (err) {
      if (!mounted) return;
      setState(() {
        _copilotHistory.add(
          _CopilotChatItem(isUser: false, text: 'Copilot error: $err'),
        );
      });
    } finally {
      if (mounted) setState(() => _copilotBusy = false);
    }
  }

  Future<void> _runNetworkPortScan({bool autoRevoke = true}) async {
    if (_netDefBusy) return;
    setState(() => _netDefBusy = true);
    try {
      final res = await widget.apiClient.runNetworkPortScan(autoRevoke: autoRevoke);
      if (!mounted) return;
      await _loadData(silent: true);
      if (!mounted) return;
      final detected = res['attack_detected'] == true;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: detected ? SentinelColors.critical : SentinelColors.safe,
          content: Text(
            detected
                ? 'Risky ports detected (${res['risky_ports_found'] ?? 0}) & contained (${((res['revoked_actions'] as List?) ?? []).length})!'
                : 'Port scan clean (${((res['open_ports'] as List?) ?? []).length} open) • System stable.',
            style: const TextStyle(color: Colors.white),
          ),
        ),
      );
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Port scan failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _netDefBusy = false);
    }
  }

  Future<void> _rotateMtdEndpoint() async {
    if (_netDefBusy) return;
    setState(() => _netDefBusy = true);
    try {
      final res = await widget.apiClient.rotateMtdEndpoint();
      if (!mounted) return;
      await _loadData(silent: true);
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('MTD rotated service IP -> ${res['active_ip']}:${res['active_port']}')),
      );
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('MTD rotation failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _netDefBusy = false);
    }
  }

  Future<void> _bulkAlertAction(String action) async {
    final ids = _selectedAlertIds.toList();
    if (ids.isEmpty) return;
    try {
      final res = await widget.apiClient.bulkAlertAction(alertIds: ids, action: action);
      if (!mounted) return;
      setState(() => _selectedAlertIds.clear());
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text((res['message'] ?? 'Bulk $action complete').toString())),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Bulk action failed: $err')));
      }
    }
  }

  Future<void> _openDeviceInspector(DeviceSummary dev) async {
    SystemScanReport? report;
    final selectedPaths = <String>{};
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlgState) {
          if (report == null) {
            widget.apiClient
                .runSystemScan(deviceId: dev.deviceId, autoQuarantine: false, includeUserDirs: true)
                .then((r) {
              if (ctx.mounted) setDlgState(() => report = r);
            }).catchError((_) {});
          }
          final r = report;
          final unwanted = r?.unwantedFiles ?? <Map<String, dynamic>>[];
          final apps = r?.applications ?? <Map<String, dynamic>>[];
          final files = r?.scannedFiles ?? <Map<String, dynamic>>[];
          final removable = unwanted.where((u) => u['auto_removable'] == true && u['file_path'] != null).toList();
          return AlertDialog(
            backgroundColor: SentinelColors.surface,
            title: Text(
              'Deep Inspector: ${dev.deviceBrand.isNotEmpty ? "${dev.deviceBrand} • " : ""}${dev.deviceName ?? dev.deviceId}',
              style: const TextStyle(fontSize: 15),
            ),
            content: SizedBox(
              width: 520,
              height: 440,
              child: r == null
                  ? const Center(child: Column(mainAxisSize: MainAxisSize.min, children: [CircularProgressIndicator(), SizedBox(height: 12), Text('Inspecting files, apps & unwanted clutter...')]))
                  : ListView(
                      children: [
                        Text('Files: ${r.filesScanned} • Apps Audited: ${r.applicationsAudited} • Unwanted: ${unwanted.length}', style: TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
                        const SizedBox(height: 8),
                        if (removable.isNotEmpty)
                          Wrap(
                            spacing: 8,
                            runSpacing: 6,
                            crossAxisAlignment: WrapCrossAlignment.center,
                            children: [
                              CheckboxListTile(
                                dense: true,
                                contentPadding: EdgeInsets.zero,
                                value: removable.every((u) => selectedPaths.contains(u['file_path'].toString())),
                                title: Text('Select All Removable Unwanted (${selectedPaths.length}/${removable.length})', style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold)),
                                onChanged: (v) {
                                  setDlgState(() {
                                    for (final u in removable) {
                                      final p = u['file_path'].toString();
                                      if (v == true) { selectedPaths.add(p); }
                                      else { selectedPaths.remove(p); }
                                    }
                                  });
                                },
                              ),
                              if (selectedPaths.isNotEmpty)
                                ElevatedButton.icon(
                                  style: ElevatedButton.styleFrom(backgroundColor: SentinelColors.critical),
                                  onPressed: () async {
                                    final res = await widget.apiClient.removeUnwantedFiles(
                                      deviceId: dev.deviceId,
                                      paths: selectedPaths.toList(),
                                    );
                                    selectedPaths.clear();
                                    final fresh = await widget.apiClient.runSystemScan(deviceId: dev.deviceId, autoQuarantine: false, includeUserDirs: true);
                                    if (ctx.mounted) {
                                      setDlgState(() => report = fresh);
                                      ScaffoldMessenger.of(ctx).showSnackBar(SnackBar(content: Text(res.message)));
                                    }
                                    await _loadData(silent: true);
                                  },
                                  icon: const Icon(Icons.delete_sweep, size: 16),
                                  label: Text('Remove Selected (${selectedPaths.length})'),
                                ),
                            ],
                          ),
                        const Divider(),
                        Text('Unwanted Clutter (${unwanted.length})', style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13)),
                        if (unwanted.isEmpty)
                          Text('Clean: 0 unwanted files.', style: TextStyle(fontSize: 12, color: SentinelColors.textMuted))
                        else
                          for (final u in unwanted.take(25))
                            CheckboxListTile(
                              dense: true,
                              contentPadding: EdgeInsets.zero,
                              value: u['file_path'] != null && selectedPaths.contains(u['file_path'].toString()),
                              onChanged: u['auto_removable'] == true && u['file_path'] != null
                                  ? (v) => setDlgState(() {
                                        final p = u['file_path'].toString();
                                        if (v == true) { selectedPaths.add(p); }
                                        else { selectedPaths.remove(p); }
                                      })
                                  : null,
                              title: Text('${u['file_name'] ?? ''}', style: const TextStyle(fontSize: 12)),
                              subtitle: Text('${u['category'] ?? ''} • ${u['reason'] ?? ''}', style: const TextStyle(fontSize: 11)),
                            ),
                        const Divider(),
                        Text('Audited Applications (${apps.length})', style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13)),
                        for (final a in apps.take(25))
                          ListTile(
                            dense: true,
                            contentPadding: EdgeInsets.zero,
                            title: Text('${a['app_name'] ?? ''}', style: const TextStyle(fontSize: 12)),
                            subtitle: Text('${a['publisher'] ?? a['source'] ?? ''}', style: const TextStyle(fontSize: 11)),
                            trailing: _PillBadge((a['status'] ?? 'safe').toString().toUpperCase(), a['status'] == 'safe' ? SentinelColors.safe : SentinelColors.high),
                          ),
                        const Divider(),
                        Text('Inspected Device Files (${files.length})', style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13)),
                        for (final f in files.take(25))
                          ListTile(
                            dense: true,
                            contentPadding: EdgeInsets.zero,
                            title: Text('${f['file_name'] ?? ''}', style: const TextStyle(fontSize: 12)),
                            subtitle: Text('${f['location_scope'] ?? 'host'}', style: const TextStyle(fontSize: 11)),
                            trailing: _PillBadge((f['status'] ?? 'clean').toString().toUpperCase(), f['status'] == 'clean' ? SentinelColors.safe : SentinelColors.critical),
                          ),
                      ],
                    ),
            ),
            actions: [
              TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Close')),
            ],
          );
        },
      ),
    );
  }

  String _formatMttr(double seconds) {
    if (seconds <= 0) return '—';
    if (seconds < 60) return '${seconds.toStringAsFixed(1)} sec';
    return '${(seconds / 60).toStringAsFixed(1)} min';
  }

  String _shortTime(String iso) {
    final dt = DateTime.tryParse(iso)?.toLocal();
    if (dt == null) return iso;
    final hh = dt.hour.toString().padLeft(2, '0');
    final mm = dt.minute.toString().padLeft(2, '0');
    return '${dt.day}/${dt.month} $hh:$mm';
  }

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final isDesktop = constraints.maxWidth >= 900;
        if (isDesktop) {
          return _buildDesktopScaffold();
        }
        return _buildMobileScaffold();
      },
    );
  }

  // =========================================================================
  // DESKTOP / WEB SOC LAYOUT (>= 900px)
  // =========================================================================
  Widget _buildLiveNotificationBanner() {
    final unread = _notifications.where((n) => !n.isRead && n.id != _dismissedBannerId).toList();
    if (unread.isEmpty) return const SizedBox.shrink();
    final n = unread.first;
    final isSafe = n.severity == 'safe';
    final accent = isSafe ? SentinelColors.safe : SentinelColors.critical;
    return Container(
      width: double.infinity,
      margin: const EdgeInsets.fromLTRB(14, 10, 14, 4),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: accent.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: accent.withValues(alpha: 0.7)),
      ),
      child: Row(
        children: [
          Icon(
            isSafe ? Icons.verified_user_rounded : Icons.warning_amber_rounded,
            color: accent,
            size: 18,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  n.title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold, color: accent),
                ),
                Text(
                  n.message,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 11, color: Colors.white),
                ),
              ],
            ),
          ),
          TextButton(
            onPressed: _openNotificationsDialog,
            child: const Text('Details', style: TextStyle(fontSize: 11)),
          ),
          IconButton(
            icon: const Icon(Icons.close, size: 16),
            onPressed: () => setState(() => _dismissedBannerId = n.id),
          ),
        ],
      ),
    );
  }

  Widget _buildDesktopScaffold() {
    return Scaffold(
      backgroundColor: SentinelColors.bg,
      body: Row(
        children: [
          _buildSidebar(),
          Expanded(
            child: Column(
              children: [
                _buildDesktopTopBar(),
                _buildLiveNotificationBanner(),
                if (_error != null)
                  Container(
                    width: double.infinity,
                    margin: const EdgeInsets.fromLTRB(20, 12, 20, 0),
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: SentinelColors.critical.withValues(alpha: 0.15),
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: SentinelColors.critical),
                    ),
                    child: Text(_error!, style: const TextStyle(color: Colors.white)),
                  ),
                Expanded(
                  child: _loading && _analytics == null
                      ? const Center(child: CircularProgressIndicator())
                      : _buildDesktopBody(),
                ),
                _buildFooterStatus(),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildSidebar() {
    final navItems = [
      (_NavSection.dashboard, Icons.home_rounded, 'Dashboard'),
      (_NavSection.alerts, Icons.warning_amber_rounded, 'Alerts'),
      (_NavSection.security, Icons.security_rounded, 'Protect & Vault'),
      (_NavSection.vault, Icons.enhanced_encryption_rounded, 'Data Vault'),
      (_NavSection.workflows, Icons.hub_outlined, 'Workflows & IOC'),
      (_NavSection.graph, Icons.account_tree_outlined, 'Attack Graph'),
      (_NavSection.copilot, Icons.auto_awesome_rounded, 'AI Copilot'),
      (_NavSection.analytics, Icons.analytics_outlined, 'Analytics'),
      (_NavSection.devices, Icons.devices_outlined, 'Devices'),
      (_NavSection.settings, Icons.settings_outlined, 'Settings'),
    ];

    return Container(
      width: 224,
      decoration: BoxDecoration(
        color: SentinelColors.sidebar,
        border: Border(right: BorderSide(color: SentinelColors.border)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(18, 20, 18, 20),
            child: Row(
              children: [
                Container(
                  width: 40,
                  height: 40,
                  decoration: BoxDecoration(
                    gradient: const LinearGradient(
                      colors: [Color(0xFF103429), Color(0xFF0A1412)],
                      begin: Alignment.topLeft,
                      end: Alignment.bottomRight,
                    ),
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(
                      color: SentinelColors.cyan.withValues(alpha: 0.55),
                      width: 1.4,
                    ),
                    boxShadow: [
                      BoxShadow(
                        color: SentinelColors.cyan.withValues(alpha: 0.22),
                        blurRadius: 12,
                      ),
                    ],
                  ),
                  child: Icon(
                    Icons.verified_user_rounded,
                    size: 22,
                    color: SentinelColors.cyan,
                  ),
                ),
                const SizedBox(width: 10),
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'SentinelDLP',
                        style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                      ),
                      Text(
                        'AI-Driven Data Leakage Prevention',
                        maxLines: 2,
                        style: TextStyle(fontSize: 10),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const Divider(height: 1),
          const SizedBox(height: 10),
          Expanded(
            child: ListView(
              children: [
                for (final item in navItems)
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
                    child: AnimatedContainer(
                      duration: const Duration(milliseconds: 200),
                      curve: Curves.easeOutCubic,
                      decoration: BoxDecoration(
                        gradient: _section == item.$1
                            ? LinearGradient(
                                colors: [SentinelColors.primary, SentinelColors.cyan],
                                begin: Alignment.centerLeft,
                                end: Alignment.centerRight,
                              )
                            : null,
                        borderRadius: BorderRadius.circular(10),
                        boxShadow: _section == item.$1
                            ? [
                                BoxShadow(
                                  color: SentinelColors.primary.withValues(alpha: 0.28),
                                  blurRadius: 10,
                                  offset: const Offset(0, 3),
                                ),
                              ]
                            : null,
                      ),
                      child: Material(
                        color: Colors.transparent,
                        borderRadius: BorderRadius.circular(10),
                        child: InkWell(
                          borderRadius: BorderRadius.circular(10),
                          onTap: () => setState(() => _section = item.$1),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
                            child: Row(
                              children: [
                                Icon(
                                  item.$2,
                                  size: 19,
                                  color: _section == item.$1 ? Colors.white : SentinelColors.textMuted,
                                ),
                                const SizedBox(width: 12),
                                Expanded(
                                  child: Text(
                                    item.$3,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 14,
                                      fontWeight: _section == item.$1 ? FontWeight.w600 : FontWeight.w500,
                                      color: _section == item.$1 ? Colors.white : SentinelColors.textMuted,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
              ],
            ),
          ),
          const Divider(height: 1),
          Padding(
            padding: const EdgeInsets.fromLTRB(10, 8, 10, 2),
            child: InkWell(
              borderRadius: BorderRadius.circular(8),
              onTap: _openWebsite,
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
                child: Row(
                  children: [
                    Icon(Icons.public_rounded, size: 19, color: SentinelColors.cyan),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Text(
                        'Product Website',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(color: SentinelColors.cyan, fontWeight: FontWeight.w600),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(10, 2, 10, 10),
            child: InkWell(
              borderRadius: BorderRadius.circular(8),
              onTap: widget.onLogout,
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
                child: Row(
                  children: [
                    Icon(Icons.logout_rounded, size: 19, color: SentinelColors.textMuted),
                    const SizedBox(width: 12),
                    Text('Logout', style: TextStyle(color: SentinelColors.textMuted)),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Future<void> _toggleSystemPower() async {
    if (_powerBusy) return;
    setState(() => _powerBusy = true);
    final nextVal = !_protectionEnabled;
    try {
      final actual = await widget.apiClient.setSystemPower(nextVal);
      if (!mounted) return;
      setState(() => _protectionEnabled = actual);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          backgroundColor: actual ? const Color(0xFF064E3B) : const Color(0xFF92400E),
          content: Text(
            actual
                ? 'SentinelDLP Protection turned ON (Monitors active)'
                : 'SentinelDLP Protection turned OFF (Monitors paused)',
            style: const TextStyle(color: Colors.white, fontWeight: FontWeight.bold),
          ),
        ),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Toggle failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _powerBusy = false);
    }
  }

  Widget _buildPowerSwitchPill({bool compact = false}) {
    final on = _protectionEnabled;
    final col = on ? SentinelColors.safe : SentinelColors.medium;
    return InkWell(
      borderRadius: BorderRadius.circular(20),
      onTap: _powerBusy ? null : _toggleSystemPower,
      child: Container(
        padding: EdgeInsets.symmetric(horizontal: compact ? 8 : 11, vertical: 5),
        decoration: BoxDecoration(
          color: col.withValues(alpha: 0.16),
          borderRadius: BorderRadius.circular(20),
          border: Border.all(color: col.withValues(alpha: 0.65)),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(
              on ? Icons.power_settings_new_rounded : Icons.pause_circle_outline_rounded,
              size: compact ? 13 : 15,
              color: col,
            ),
            const SizedBox(width: 5),
            Text(
              compact ? (on ? 'ON' : 'OFF') : (on ? 'Protection: ON' : 'Protection: OFF'),
              style: TextStyle(fontSize: compact ? 11 : 12, fontWeight: FontWeight.bold, color: col),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildDesktopTopBar() {
    return Container(
      height: 58,
      padding: const EdgeInsets.symmetric(horizontal: 22),
      decoration: BoxDecoration(
        color: SentinelColors.bg,
        border: Border(bottom: BorderSide(color: SentinelColors.border)),
      ),
      child: Row(
        children: [
          Text(
            _section.name[0].toUpperCase() + _section.name.substring(1),
            style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
          ),
          const Spacer(),
          _buildPowerSwitchPill(),
          const SizedBox(width: 10),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
            decoration: BoxDecoration(
              color: SentinelColors.safe.withValues(alpha: 0.14),
              borderRadius: BorderRadius.circular(20),
              border: Border.all(color: SentinelColors.safe.withValues(alpha: 0.5)),
            ),
            child: const Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(Icons.circle, size: 9, color: SentinelColors.safe),
                SizedBox(width: 6),
                Text('System Online', style: TextStyle(fontSize: 12, color: SentinelColors.safe)),
              ],
            ),
          ),
          const SizedBox(width: 14),
          OutlinedButton.icon(
            onPressed: _openNotificationsDialog,
            icon: Icon(Icons.notifications_outlined, size: 16, color: SentinelColors.safe),
            label: Text('${_notifications.where((n) => !n.isRead).length}'),
          ),
          const SizedBox(width: 6),
          IconButton(
            tooltip: widget.isDarkTheme ? 'Switch to Light Mode' : 'Switch to Dark Mode',
            onPressed: () => widget.onThemeChanged?.call(!widget.isDarkTheme, widget.themeAccent),
            icon: Icon(widget.isDarkTheme ? Icons.light_mode_rounded : Icons.dark_mode_rounded, size: 20),
          ),
          IconButton(
            tooltip: 'Refresh Telemetry',
            onPressed: () => _loadData(showFeedback: true),
            icon: const Icon(Icons.refresh, size: 20),
          ),
          const SizedBox(width: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
            decoration: BoxDecoration(
              color: SentinelColors.surface,
              borderRadius: BorderRadius.circular(20),
              border: Border.all(color: SentinelColors.border),
            ),
            child: Row(
              children: [
                Icon(Icons.person_outline, size: 16, color: SentinelColors.cyan),
                const SizedBox(width: 6),
                Text(widget.username, style: const TextStyle(fontSize: 13)),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildFooterStatus() {
    final ts = _lastUpdated == null
        ? 'syncing...'
        : '${_lastUpdated!.hour.toString().padLeft(2, '0')}:${_lastUpdated!.minute.toString().padLeft(2, '0')}:${_lastUpdated!.second.toString().padLeft(2, '0')}';
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 8),
      decoration: BoxDecoration(
        border: Border(top: BorderSide(color: SentinelColors.border)),
      ),
      child: Row(
        children: [
          Icon(
            _protectionEnabled ? Icons.check_circle : Icons.pause_circle_filled,
            size: 14,
            color: _protectionEnabled ? SentinelColors.safe : SentinelColors.medium,
          ),
          const SizedBox(width: 6),
          Text(
            '${_protectionEnabled ? 'Protection ON' : 'Protection OFF (Paused)'} • Last updated: $ts • ${_wsConnected ? 'LIVE WebSocket' : (widget.fcmReady ? 'FCM Live' : 'Live Polling (10s)')}',
            style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
          ),
        ],
      ),
    );
  }

  Widget _buildDesktopBody() {
    Widget tab;
    switch (_section) {
      case _NavSection.dashboard:
        tab = _buildDesktopDashboardTab();
      case _NavSection.alerts:
        tab = _buildAlertsTab(isDesktop: true);
      case _NavSection.security:
        tab = _buildSecurityTab();
      case _NavSection.vault:
        tab = _buildDataVaultTab();
      case _NavSection.workflows:
        tab = _buildWorkflowsAndIntelTab();
      case _NavSection.graph:
        tab = _buildGraphTab();
      case _NavSection.copilot:
        tab = _buildCopilotTab();
      case _NavSection.analytics:
        tab = _buildAnalyticsTab();
      case _NavSection.devices:
        tab = _buildDevicesTab();
      case _NavSection.settings:
        tab = _buildSettingsTab();
    }
    return AnimatedSwitcher(
      duration: const Duration(milliseconds: 220),
      switchInCurve: Curves.easeOutCubic,
      switchOutCurve: Curves.easeInCubic,
      transitionBuilder: (child, anim) {
        final slide = Tween<Offset>(
          begin: const Offset(0, 0.015),
          end: Offset.zero,
        ).animate(anim);
        return FadeTransition(
          opacity: anim,
          child: SlideTransition(position: slide, child: child),
        );
      },
      child: KeyedSubtree(key: ValueKey('desk_${_section.name}'), child: tab),
    );
  }

  Widget _buildDesktopDashboardTab() {
    final a = _analytics;
    return LayoutBuilder(
      builder: (context, box) {
        final w = box.maxWidth;
        final cols = w >= 1120 ? 4 : (w >= 620 ? 2 : 1);
        final cardW = cols == 1 ? w - 40 : ((w - 40 - (cols - 1) * 14) / cols);
        return ListView(
          padding: const EdgeInsets.all(20),
          children: [
            Wrap(
              spacing: 14,
              runSpacing: 14,
              children: [
                SizedBox(
                  width: cardW,
                  child: _SentinelKpiCard(
                    title: 'Total Events',
                    value: '${a?.totalEvents ?? 0}',
                    badge: 'USB: ${a?.usbEvents ?? 0}',
                    icon: Icons.description_outlined,
                    accent: SentinelColors.primary,
                  ),
                ),
                SizedBox(
                  width: cardW,
                  child: _SentinelKpiCard(
                    title: 'Open Alerts',
                    value: '${a?.openAlerts ?? 0}',
                    badge: 'Total: ${a?.totalAlerts ?? 0}',
                    icon: Icons.warning_amber_rounded,
                    accent: SentinelColors.critical,
                  ),
                ),
                SizedBox(
                  width: cardW,
                  child: _SentinelKpiCard(
                    title: 'Quarantined',
                    value: '${a?.simulatedBlockedCount ?? 0}',
                    badge: 'Policy isolated',
                    icon: Icons.verified_user_outlined,
                    accent: SentinelColors.safe,
                  ),
                ),
                SizedBox(
                  width: cardW,
                  child: _SentinelKpiCard(
                    title: 'MTTR',
                    value: _formatMttr(a?.mttrSeconds ?? 0),
                    badge: 'Mean response',
                    icon: Icons.schedule_rounded,
                    accent: SentinelColors.purple,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 18),
            // Middle row: Risk Trend (Last 7 Days) + Top Risky Users
            w >= 960
                ? Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Expanded(
                        flex: 2,
                        child: _buildDashboardTrendCard(a),
                      ),
                      const SizedBox(width: 16),
                      Expanded(
                        flex: 1,
                        child: _buildTopRiskyUsersCard(a),
                      ),
                    ],
                  )
                : Column(
                    children: [
                      _buildDashboardTrendCard(a),
                      const SizedBox(height: 14),
                      _buildTopRiskyUsersCard(a),
                    ],
                  ),
            const SizedBox(height: 18),
            _buildConnectedSecurityCard(),
            // Bottom row: Recent High-Risk Events
            _buildRecentHighRiskCard(),
          ],
        );
      },
    );
  }

  Widget _buildDashboardTrendCard(DashboardAnalytics? a) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Text(
                  'Risk Trend (Last 7 Days)',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const Spacer(),
                _LegendDot('Normal', SentinelColors.cyan),
                const SizedBox(width: 14),
                _LegendDot('Risky', SentinelColors.critical),
              ],
            ),
            const SizedBox(height: 14),
            RiskTrendChart(points: a?.riskTrend7d ?? []),
          ],
        ),
      ),
    );
  }

  Widget _buildTopRiskyUsersCard(DashboardAnalytics? a) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Top Risky Users',
              style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 12),
            if (a == null || a.topRiskyUsers.isEmpty)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 48),
                child: Center(
                  child: Text(
                    'No risky users flagged yet.',
                    style: TextStyle(color: SentinelColors.textMuted),
                  ),
                ),
              )
            else
              for (final u in a.topRiskyUsers)
                Padding(
                  padding: const EdgeInsets.only(bottom: 10),
                  child: Container(
                    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
                    decoration: BoxDecoration(
                      color: SentinelColors.surfaceAlt.withValues(alpha: 0.45),
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(u.username, style: const TextStyle(fontWeight: FontWeight.w600)),
                              Text(
                                '${u.alertCount} alert(s) • ${u.latestDeviceId}',
                                style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                              ),
                            ],
                          ),
                        ),
                        _PillBadge('${u.maxRiskScore}', SentinelColors.forScore(u.maxRiskScore)),
                      ],
                    ),
                  ),
                ),
          ],
        ),
      ),
    );
  }

  Widget _buildRecentHighRiskCard() {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Text(
                  'Recent Alerts',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const Spacer(),
                TextButton(
                  onPressed: () => setState(() => _section = _NavSection.alerts),
                  child: const Text('View All Alerts'),
                ),
              ],
            ),
            const SizedBox(height: 8),
            if (_alerts.isEmpty)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 30),
                child: Center(
                  child: Text(
                    'No threat alerts yet. Endpoint monitors are active.',
                    style: TextStyle(color: SentinelColors.textMuted),
                  ),
                ),
              )
            else
              SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: DataTable(
                  showCheckboxColumn: false,
                  headingRowHeight: 38,
                  columns: const [
                    DataColumn(label: Text('Time')),
                    DataColumn(label: Text('User')),
                    DataColumn(label: Text('Severity')),
                    DataColumn(label: Text('Score')),
                    DataColumn(label: Text('Status')),
                    DataColumn(label: Text('Reason')),
                  ],
                  rows: [
                    for (final alert in _alerts.take(6))
                      DataRow(
                        onSelectChanged: (_) => _openAlert(alert.id, isDesktop: true),
                        cells: [
                          DataCell(Text(_shortTime(alert.createdAt))),
                          DataCell(Text(alert.username ?? alert.deviceId)),
                          DataCell(_PillBadge(alert.severity, SentinelColors.forSeverity(alert.severity))),
                          DataCell(
                            Text(
                              '${alert.riskScore}',
                              style: const TextStyle(fontWeight: FontWeight.bold),
                            ),
                          ),
                          DataCell(
                            _PillBadge(
                              alert.status == 'simulated_quarantine' ? 'Quarantined' : alert.status,
                              alert.status == 'open' ? SentinelColors.high : SentinelColors.safe,
                            ),
                          ),
                          DataCell(
                            SizedBox(
                              width: 320,
                              child: Text(
                                alert.title,
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                          ),
                        ],
                      ),
                  ],
                ),
              ),
          ],
        ),
      ),
    );
  }

  // =========================================================================
  // MOBILE LAYOUT (< 900px) — Matches Right Side of Mockup
  // =========================================================================
  Widget _buildMobileScaffold() {
    return Scaffold(
      appBar: AppBar(
        backgroundColor: SentinelColors.sidebar,
        title: Row(
          children: [
            Container(
              width: 32,
              height: 32,
              decoration: BoxDecoration(
                gradient: const LinearGradient(
                  colors: [Color(0xFF103429), Color(0xFF0A1412)],
                ),
                borderRadius: BorderRadius.circular(9),
                border: Border.all(
                  color: SentinelColors.cyan.withValues(alpha: 0.55),
                ),
              ),
              child: Icon(
                Icons.verified_user_rounded,
                size: 18,
                color: SentinelColors.cyan,
              ),
            ),
            const SizedBox(width: 9),
            const Expanded(
              child: Text(
                'SentinelDLP',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontWeight: FontWeight.bold),
              ),
            ),
            _PillBadge(
              _wsConnected ? 'LIVE WS' : (widget.fcmReady ? 'FCM' : 'POLL'),
              _wsConnected ? SentinelColors.safe : SentinelColors.medium,
            ),
          ],
        ),
        actions: [
          Center(child: Padding(padding: const EdgeInsets.only(right: 4), child: _buildPowerSwitchPill(compact: true))),
          IconButton(
            tooltip: 'Notifications',
            icon: Icon(
              _notifications.any((n) => !n.isRead)
                  ? Icons.notifications_active_rounded
                  : Icons.notifications_outlined,
              color: _notifications.any((n) => !n.isRead) ? SentinelColors.safe : null,
            ),
            onPressed: _openNotificationsDialog,
          ),
          PopupMenuButton<String>(
            tooltip: 'All Host Operations',
            icon: const Icon(Icons.apps_rounded),
            onSelected: (val) {
              if (val == '__website__') {
                _openWebsite();
                return;
              }
              final sec = _NavSection.values.firstWhere(
                (e) => e.name == val,
                orElse: () => _NavSection.dashboard,
              );
              setState(() => _section = sec);
            },
            itemBuilder: (_) => const [
              PopupMenuItem(value: 'dashboard', child: Text('Executive Overview (Home)')),
              PopupMenuItem(value: 'analytics', child: Text('7-Day Analytics')),
              PopupMenuItem(value: 'vault', child: Text('Data Vault & Zero-Trust')),
              PopupMenuItem(value: 'workflows', child: Text('Workflows & Threat Intel')),
              PopupMenuItem(value: 'graph', child: Text('Threat Attack Graph')),
              PopupMenuItem(value: 'devices', child: Text('Devices & QR Pairing')),
              PopupMenuItem(value: 'settings', child: Text('Settings & Users')),
              PopupMenuDivider(),
              PopupMenuItem(value: '__website__', child: Text('Open Product Website (/site)')),
            ],
          ),
          IconButton(
            tooltip: widget.isDarkTheme ? 'Light Mode' : 'Dark Mode',
            icon: Icon(widget.isDarkTheme ? Icons.light_mode_rounded : Icons.dark_mode_rounded),
            onPressed: () => widget.onThemeChanged?.call(!widget.isDarkTheme, widget.themeAccent),
          ),
          IconButton(icon: const Icon(Icons.refresh), onPressed: () => _loadData(showFeedback: true)),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: () => _loadData(showFeedback: true),
        child: _loading && _analytics == null
            ? const Center(child: CircularProgressIndicator())
            : Column(
                children: [
                  _buildLiveNotificationBanner(),
                  Expanded(child: _buildMobileBody()),
                ],
              ),
      ),
      bottomNavigationBar: NavigationBar(
        backgroundColor: SentinelColors.sidebar,
        selectedIndex: () {
          const mobileTabs = [
            _NavSection.dashboard,
            _NavSection.alerts,
            _NavSection.security,
            _NavSection.copilot,
            _NavSection.settings,
          ];
          final idx = mobileTabs.indexOf(_section);
          return idx >= 0 ? idx : 4;
        }(),
        onDestinationSelected: (idx) {
          const mobileTabs = [
            _NavSection.dashboard,
            _NavSection.alerts,
            _NavSection.security,
            _NavSection.copilot,
            _NavSection.settings,
          ];
          setState(() => _section = mobileTabs[idx]);
        },
        destinations: const [
          NavigationDestination(icon: Icon(Icons.home_outlined), label: 'Home'),
          NavigationDestination(icon: Icon(Icons.warning_amber_rounded), label: 'Alerts'),
          NavigationDestination(icon: Icon(Icons.security_rounded), label: 'Protect'),
          NavigationDestination(icon: Icon(Icons.auto_awesome_rounded), label: 'Copilot'),
          NavigationDestination(icon: Icon(Icons.grid_view_rounded), label: 'More'),
        ],
      ),
    );
  }

  Widget _buildMobileBody() {
    Widget tab;
    switch (_section) {
      case _NavSection.dashboard:
        tab = _buildMobileHomeTab();
      case _NavSection.alerts:
        tab = _buildAlertsTab(isDesktop: false);
      case _NavSection.security:
        tab = _buildSecurityTab();
      case _NavSection.vault:
        tab = _buildDataVaultTab();
      case _NavSection.workflows:
        tab = _buildWorkflowsAndIntelTab();
      case _NavSection.graph:
        tab = _buildGraphTab();
      case _NavSection.copilot:
        tab = _buildCopilotTab();
      case _NavSection.analytics:
        tab = _buildAnalyticsTab();
      case _NavSection.devices:
        tab = _buildDevicesTab();
      case _NavSection.settings:
        tab = _buildSettingsTab();
    }
    return AnimatedSwitcher(
      duration: const Duration(milliseconds: 220),
      switchInCurve: Curves.easeOutCubic,
      switchOutCurve: Curves.easeInCubic,
      transitionBuilder: (child, anim) {
        final slide = Tween<Offset>(
          begin: const Offset(0, 0.015),
          end: Offset.zero,
        ).animate(anim);
        return FadeTransition(
          opacity: anim,
          child: SlideTransition(position: slide, child: child),
        );
      },
      child: KeyedSubtree(key: ValueKey('mob_${_section.name}'), child: tab),
    );
  }

  Widget _buildMobileHomeTab() {
    final topAlert = _alerts.isNotEmpty ? _alerts.first : null;
    final scores = (topAlert?.evidence['component_scores'] as Map<String, dynamic>?) ?? {};
    final piiScore = ((scores['pii_score'] as num?) ?? 0).toDouble();
    final contentScore = ((scores['content_score'] as num?) ?? 0).toDouble();
    final behaviorScore = ((scores['behavior_score'] as num?) ?? 0).toDouble();

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        _buildConnectedSecurityCard(),
        if (_error != null)
          Card(
            color: SentinelColors.critical.withValues(alpha: 0.2),
            child: Padding(padding: const EdgeInsets.all(12), child: Text(_error!)),
          ),
        if (topAlert != null) ...[
          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              gradient: LinearGradient(
                colors: [
                  SentinelColors.forSeverity(topAlert.severity),
                  SentinelColors.forSeverity(topAlert.severity).withValues(alpha: 0.72),
                ],
              ),
              borderRadius: BorderRadius.circular(14),
            ),
            child: Row(
              children: [
                const CircleAvatar(
                  backgroundColor: Colors.white24,
                  child: Icon(Icons.warning_amber_rounded, color: Colors.white),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '${topAlert.severity.toUpperCase()} Alert',
                        style: const TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.bold,
                          color: Colors.white,
                        ),
                      ),
                      Text(
                        topAlert.title,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 12, color: Colors.white70),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 16),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                children: [
                  RiskScoreGauge(score: topAlert.riskScore, size: 150),
                  const SizedBox(height: 18),
                  const Align(
                    alignment: Alignment.centerLeft,
                    child: Text('Risk Factors', style: TextStyle(fontWeight: FontWeight.bold)),
                  ),
                  const SizedBox(height: 10),
                  _MobileRiskBar('Content Sensitivity', contentScore, SentinelColors.critical),
                  const SizedBox(height: 8),
                  _MobileRiskBar('Behaviour Anomaly', behaviorScore, SentinelColors.medium),
                  const SizedBox(height: 8),
                  _MobileRiskBar('Presidio PII Risk', piiScore, SentinelColors.purple),
                  const SizedBox(height: 18),
                  Row(
                    children: [
                      Expanded(
                        child: FilledButton.icon(
                          style: FilledButton.styleFrom(backgroundColor: SentinelColors.primary),
                          onPressed: () => _openAlert(topAlert.id, isDesktop: false),
                          icon: const Icon(Icons.visibility_outlined, size: 18),
                          label: const Text('View Details'),
                        ),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: FilledButton.icon(
                          style: FilledButton.styleFrom(backgroundColor: SentinelColors.critical),
                          onPressed: () => _quickSimulateBlock(topAlert.id),
                          icon: const Icon(Icons.block, size: 18),
                          label: const Text('Quarantine'),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ] else
          Card(
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: const Column(
                children: [
                  Icon(Icons.verified_user_outlined, size: 46, color: SentinelColors.safe),
                  SizedBox(height: 8),
                  Text('No active alerts. Endpoint protection is monitoring.'),
                ],
              ),
            ),
          ),
        const SizedBox(height: 14),
        Row(
          children: [
            Expanded(
              child: _SentinelKpiCard(
                title: 'Open Alerts',
                value: '${_analytics?.openAlerts ?? 0}',
                badge: 'Events: ${_analytics?.totalEvents ?? 0}',
                icon: Icons.warning_amber_rounded,
                accent: SentinelColors.critical,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: _SentinelKpiCard(
                title: 'USB Events',
                value: '${_analytics?.usbEvents ?? 0}',
                badge: 'MTTR: ${_formatMttr(_analytics?.mttrSeconds ?? 0)}',
                icon: Icons.usb_rounded,
                accent: SentinelColors.cyan,
              ),
            ),
          ],
        ),
      ],
    );
  }

  String _formatBytes(int b) {
    if (b >= 1048576) return '${(b / 1048576).toStringAsFixed(2)} MB';
    if (b >= 1024) return '${(b / 1024).toStringAsFixed(1)} KB';
    return '$b B';
  }

  Widget _buildSecurityTab() {
    final sres = _latestSystemScan;
    final devicesList = _analytics?.devices ?? <DeviceSummary>[];
    final unwantedFiles = sres?.unwantedFiles ?? <Map<String, dynamic>>[];
    final virusList = sres?.virusFindings ?? <Map<String, dynamic>>[];
    final appsList = sres?.applications ?? <Map<String, dynamic>>[];
    final scannedFilesList = sres?.scannedFiles ?? <Map<String, dynamic>>[];
    final unwantedApps = appsList
        .where((a) => a['status'] == 'threat' || a['status'] == 'unwanted_pua')
        .toList();
    final hasRemovableUnwanted = unwantedFiles.any((u) => u['auto_removable'] == true);

    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Genuine Device Scanner & Virus Prevention',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                Text(
                  'Scans real device files file-by-file, audits installed & running apps application-by-application, detects viruses with forensic hashes, and isolates threats.',
                  style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                ),
                const SizedBox(height: 12),
                if (devicesList.isNotEmpty) ...[
                  DropdownButtonFormField<String>(
                    initialValue: devicesList.any((d) => d.deviceId == _targetScanDeviceId)
                        ? _targetScanDeviceId
                        : '',
                    isExpanded: true,
                    decoration: const InputDecoration(
                      labelText: 'Target Device to Scan',
                      isDense: true,
                      border: OutlineInputBorder(),
                    ),
                    items: [
                      const DropdownMenuItem(
                        value: '',
                        child: Text('Host Backend Workstation (Auto)'),
                      ),
                      for (final d in devicesList)
                        DropdownMenuItem(
                          value: d.deviceId,
                          child: Text(
                            '${d.deviceName ?? d.deviceId} (${d.osPlatform})',
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                    ],
                    onChanged: (val) => setState(() {
                      final nextId = val ?? '';
                      _targetScanDeviceId = nextId;
                      _latestClean = null;
                      _latestUnwanted = null;
                      _latestSystemScan = nextId.isEmpty
                          ? (_systemHistory.isNotEmpty ? _systemHistory.first : null)
                          : _systemHistory.where((s) => s.targetDeviceId == nextId).firstOrNull;
                    }),
                  ),
                  const SizedBox(height: 8),
                ],
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    FilterChip(
                      label: const Text('Deep Scan Folders', style: TextStyle(fontSize: 12)),
                      selected: _includeUserDirs,
                      onSelected: (v) => setState(() => _includeUserDirs = v),
                    ),
                    FilterChip(
                      label: const Text('Auto-Prevent Viruses', style: TextStyle(fontSize: 12)),
                      selected: _autoQuarantineSys,
                      onSelected: (v) => setState(() => _autoQuarantineSys = v),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: SentinelColors.bg,
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(
                      color: (_scanningSystem || _cleaningSystem)
                          ? SentinelColors.cyan
                          : (sres != null && sres.virusesFound > 0
                              ? SentinelColors.critical
                              : SentinelColors.primary.withValues(alpha: 0.45)),
                    ),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Container(
                            width: 68,
                            height: 68,
                            decoration: BoxDecoration(
                              shape: BoxShape.circle,
                              gradient: RadialGradient(
                                colors: [
                                  (_scanningSystem || _cleaningSystem
                                          ? SentinelColors.cyan
                                          : (sres != null && sres.virusesFound > 0
                                              ? SentinelColors.critical
                                              : SentinelColors.safe))
                                      .withValues(alpha: 0.28),
                                  SentinelColors.surface,
                                ],
                              ),
                              border: Border.all(
                                width: 2,
                                color: _scanningSystem || _cleaningSystem
                                    ? SentinelColors.cyan
                                    : (sres != null && sres.virusesFound > 0
                                        ? SentinelColors.critical
                                        : SentinelColors.safe),
                              ),
                            ),
                            child: Center(
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  AnimatedRotation(
                                    turns: _scanningSystem
                                        ? _scanPct / 20.0
                                        : (_cleaningSystem ? _cleanPct / 20.0 : 0.0),
                                    duration: const Duration(milliseconds: 450),
                                    child: Icon(
                                      _cleaningSystem
                                          ? Icons.cleaning_services_rounded
                                          : (_scanningSystem ? Icons.radar_rounded : Icons.shield_outlined),
                                      size: 20,
                                      color: _scanningSystem || _cleaningSystem
                                          ? SentinelColors.cyan
                                          : (sres != null && sres.virusesFound > 0
                                              ? SentinelColors.critical
                                              : SentinelColors.safe),
                                    ),
                                  ),
                                  Text(
                                    _cleaningSystem
                                        ? '$_cleanPct%'
                                        : (_scanningSystem
                                            ? '$_scanPct%'
                                            : (sres != null ? '${sres.healthScore}%' : 'READY')),
                                    style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
                                  ),
                                ],
                              ),
                            ),
                          ),
                          const SizedBox(width: 14),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  () {
                                    final tList = devicesList.where((d) => d.deviceId == _targetScanDeviceId).toList();
                                    final tLabel = tList.isNotEmpty ? (tList.first.deviceName ?? tList.first.deviceId) : 'Host Workstation';
                                    if (_cleaningSystem) return 'Cleaning $tLabel Stage ${_cleanStage.clamp(0, 3) + 1}/4...';
                                    if (_scanningSystem) return 'Scanning $tLabel Step ${_scanStage.clamp(0, 4) + 1}/5...';
                                    if (sres != null) {
                                      return '${sres.targetDeviceId.isNotEmpty ? sres.targetDeviceId : tLabel}: Verified ${sres.filesScanned} files & ${sres.applicationsAudited} apps';
                                    }
                                    return 'Target: $tLabel • Thorough device-scoped scan';
                                  }(),
                                  style: const TextStyle(fontSize: 13, fontWeight: FontWeight.bold),
                                ),
                                const SizedBox(height: 6),
                                LinearProgressIndicator(
                                  value: _cleaningSystem
                                      ? _cleanPct / 100.0
                                      : (_scanningSystem ? _scanPct / 100.0 : (sres != null ? 1.0 : 0.0)),
                                  backgroundColor: SentinelColors.border,
                                  color: (_scanningSystem || _cleaningSystem)
                                      ? SentinelColors.cyan
                                      : SentinelColors.safe,
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  _scanningSystem
                                      ? [
                                          'Checking Protected Folders & Vault Integrity...',
                                          'Inspecting Downloads, Desktop & Documents...',
                                          'Auditing Running & Installed Apps (App-by-App)...',
                                          'Scanning Unwanted Junk, Temp & Clutter...',
                                          'Verifying Network Sockets, Startup & Devices...',
                                        ][_scanStage.clamp(0, 4)]
                                      : (_cleaningSystem
                                          ? [
                                              'Isolating virus payloads into Quarantine...',
                                              'Removing unwanted junk & temp clutter...',
                                              'Terminating unsafe processes...',
                                              'Confirming all files & endpoints are safe...',
                                            ][_cleanStage.clamp(0, 3)]
                                          : 'Tap Scan Device Now to inspect carefully step-by-step.'),
                                  maxLines: 2,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                      if (_scanningSystem || sres != null) ...[
                        const SizedBox(height: 10),
                        for (final entry in [
                          (0, 'Protected Vault & Virus Signatures'),
                          (1, 'Downloads, Desktop & Documents Files'),
                          (2, 'Installed & Running Apps (App-by-App)'),
                          (3, 'Unwanted Temp, Lock & Junk Clutter'),
                          (4, 'Sockets, Startup Keys & Device Trust'),
                        ])
                          Padding(
                            padding: const EdgeInsets.only(top: 3),
                            child: Row(
                              children: [
                                Icon(
                                  (_scanningSystem && _scanStage == entry.$1)
                                      ? Icons.sync_rounded
                                      : ((!_scanningSystem && sres != null) || _scanStage > entry.$1)
                                          ? Icons.check_circle_outline_rounded
                                          : Icons.radio_button_unchecked,
                                  size: 14,
                                  color: (_scanningSystem && _scanStage == entry.$1)
                                      ? SentinelColors.cyan
                                      : ((!_scanningSystem && sres != null) || _scanStage > entry.$1)
                                          ? SentinelColors.safe
                                          : SentinelColors.textMuted,
                                ),
                                const SizedBox(width: 6),
                                Expanded(
                                  child: Text(
                                    entry.$2,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 11,
                                      color: (_scanningSystem && _scanStage == entry.$1)
                                          ? SentinelColors.textPrimary
                                          : SentinelColors.textMuted,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                      ],
                    ],
                  ),
                ),
                const SizedBox(height: 10),
                if (_removingUnwanted) ...[
                  const LinearProgressIndicator(),
                  const SizedBox(height: 10),
                ],
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  children: [
                    ElevatedButton.icon(
                      onPressed: _scanningSystem ? null : _runSystemScan,
                      icon: const Icon(Icons.radar_rounded, size: 18),
                      label: Text(_scanningSystem ? 'Scanning $_scanPct%...' : 'Scan Device Now'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _cleaningSystem ? null : _runCleanAndSecure,
                      icon: const Icon(Icons.cleaning_services_rounded, size: 18),
                      label: Text(_cleaningSystem ? 'Cleaning...' : 'Clean & Secure All'),
                    ),
                  ],
                ),
                if (sres != null) ...[
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: [
                      _PillBadge(
                        '${sres.verdict.toUpperCase()} (${sres.healthScore}/100)',
                        SentinelColors.forSeverity(
                          sres.verdict == 'at_risk'
                              ? 'critical'
                              : (sres.verdict == 'warning' ? 'medium' : 'low'),
                        ),
                      ),
                      _PillBadge(
                        'Viruses: ${sres.virusesFound} (${sres.virusesPrevented} Prevented)',
                        sres.virusesFound > 0 ? SentinelColors.critical : SentinelColors.safe,
                      ),
                      _PillBadge(
                        'Files: ${sres.filesScanned} • Apps: ${sres.applicationsAudited}',
                        SentinelColors.cyan,
                      ),
                      _PillBadge(
                        'Unwanted: ${sres.unwantedFilesFound} (${_formatBytes(sres.unwantedBytes)})',
                        sres.unwantedFilesFound > 0 ? SentinelColors.high : SentinelColors.textMuted,
                      ),
                    ],
                  ),
                  if (sres.scanOrigin == 'pending_agent')
                    Padding(
                      padding: const EdgeInsets.only(top: 8),
                      child: Text(
                        'Remote command #${sres.pendingCommandId} queued for ${sres.targetDeviceId}. Waiting for Windows Endpoint Agent check-in.',
                        style: const TextStyle(fontSize: 12, color: SentinelColors.high),
                      ),
                    ),
                  if (virusList.isNotEmpty) ...[
                    const SizedBox(height: 12),
                    Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: SentinelColors.critical.withValues(alpha: 0.1),
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: SentinelColors.critical),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            'Detected Viruses (${virusList.length}) & Forensic Evidence',
                            style: const TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.bold,
                              color: SentinelColors.critical,
                            ),
                          ),
                          const SizedBox(height: 6),
                          for (final vf in virusList.take(8))
                            Padding(
                              padding: const EdgeInsets.only(bottom: 6),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Row(
                                    children: [
                                      Expanded(
                                        child: Text(
                                          '${vf['file_name'] ?? 'virus'} (${_formatBytes((vf['file_size_bytes'] as num?)?.toInt() ?? 0)})',
                                          overflow: TextOverflow.ellipsis,
                                          style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w700),
                                        ),
                                      ),
                                      _PillBadge(
                                        vf['prevented'] == true ? 'PREVENTED' : 'SCORE ${vf['threat_score'] ?? 90}',
                                        vf['prevented'] == true ? SentinelColors.safe : SentinelColors.critical,
                                      ),
                                    ],
                                  ),
                                  Text(
                                    '${vf['threat_category'] ?? 'Malware'} • SHA256: ${(vf['sha256'] ?? '').toString().padRight(14).substring(0, 14).trim()}...',
                                    style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                                  ),
                                ],
                              ),
                            ),
                        ],
                      ),
                    ),
                  ],
                  for (final proc in sres.flaggedProcesses.take(4))
                    ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      title: Text('${proc['name'] ?? 'process'} (PID ${proc['pid'] ?? '?'})'),
                      subtitle: Text('${proc['reason'] ?? 'Flagged'}'),
                      trailing: proc['terminable'] == true && proc['pid'] != null
                          ? TextButton(
                              onPressed: () => _killProcess((proc['pid'] as num).toInt()),
                              child: const Text('Terminate', style: TextStyle(color: SentinelColors.critical)),
                            )
                          : null,
                    ),
                ],
                if (_systemHistory.isNotEmpty) ...[
                  const Divider(height: 20),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      Expanded(
                        child: Text(
                          'Recent Device Sweeps (${_systemHistory.length})',
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
                        ),
                      ),
                      TextButton(
                        onPressed: () => _cleanupHistory('system_scans'),
                        child: const Text('Clear'),
                      ),
                    ],
                  ),
                  for (final sh in _systemHistory.take(3))
                    Text(
                      '• ${sh.verdict.toUpperCase()} (${sh.healthScore}%) • Files ${sh.filesScanned} • Viruses ${sh.virusesFound} • Unwanted ${sh.unwantedFilesFound}',
                      style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                    ),
                ],
                if (_latestClean != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    '${_latestClean!.allSafe ? "ALL SAFE" : "REVIEW NEEDED"}: ${_latestClean!.statusMessage}',
                    style: TextStyle(
                      fontSize: 12,
                      fontWeight: FontWeight.w600,
                      color: _latestClean!.allSafe ? SentinelColors.safe : SentinelColors.high,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        // SEPARATE SECTION: UNWANTED FILES & UNWANTED APPLICATIONS
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 10,
                  runSpacing: 8,
                  alignment: WrapAlignment.spaceBetween,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Text(
                      'Unwanted Files & Apps (${unwantedFiles.length} Files • ${unwantedApps.length} Apps)',
                      style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                    ),
                    ElevatedButton.icon(
                      style: ElevatedButton.styleFrom(backgroundColor: SentinelColors.critical),
                      onPressed: (_removingUnwanted || !hasRemovableUnwanted)
                          ? null
                          : () => _removeUnwantedFiles(
                                paths: _selectedUnwantedPaths.isNotEmpty
                                    ? _selectedUnwantedPaths.toList()
                                    : null,
                              ),
                      icon: const Icon(Icons.delete_sweep_rounded, size: 16),
                      label: Text(
                        _removingUnwanted
                            ? 'Removing...'
                            : (_selectedUnwantedPaths.isNotEmpty
                                ? 'Remove Selected (${_selectedUnwantedPaths.length})'
                                : 'Remove All Unwanted'),
                      ),
                    ),
                  ],
                ),
                if (hasRemovableUnwanted)
                  CheckboxListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    value: unwantedFiles
                        .where((u) => u['auto_removable'] == true && u['file_path'] != null)
                        .every((u) => _selectedUnwantedPaths.contains(u['file_path'].toString())),
                    title: Text(
                      'Select All Removable Unwanted (${_selectedUnwantedPaths.length})',
                      style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
                    ),
                    onChanged: (checked) {
                      setState(() {
                        for (final u in unwantedFiles) {
                          if (u['auto_removable'] == true && u['file_path'] != null) {
                            final p = u['file_path'].toString();
                            if (checked == true) { _selectedUnwantedPaths.add(p); }
                            else { _selectedUnwantedPaths.remove(p); }
                          }
                        }
                      });
                    },
                  ),
                const SizedBox(height: 6),
                Text(
                  'Separate cleanup queue for temporary clutter, .bak/.tmp/.crdownload leftovers, 0-byte junk (${_formatBytes(sres?.unwantedBytes ?? 0)}), and unwanted PUA software.',
                  style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                ),
                if (_latestUnwanted != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    _latestUnwanted!.message,
                    style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: SentinelColors.safe),
                  ),
                ],
                const SizedBox(height: 8),
                if (unwantedFiles.isEmpty && unwantedApps.isEmpty)
                  Text(
                    'No unwanted clutter or PUA apps detected in the current scan.',
                    style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                  )
                else ...[
                  for (final u in unwantedFiles.take(10))
                    Container(
                      margin: const EdgeInsets.only(bottom: 4),
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(
                          color: u['file_path'] != null && _selectedUnwantedPaths.contains(u['file_path'].toString())
                              ? SentinelColors.primary
                              : Colors.transparent,
                        ),
                      ),
                      child: ListTile(
                        dense: true,
                        contentPadding: const EdgeInsets.symmetric(horizontal: 6),
                        leading: u['auto_removable'] == true && u['file_path'] != null
                            ? Checkbox(
                                value: _selectedUnwantedPaths.contains(u['file_path'].toString()),
                                onChanged: (v) => setState(() {
                                  final p = u['file_path'].toString();
                                  if (v == true) { _selectedUnwantedPaths.add(p); }
                                  else { _selectedUnwantedPaths.remove(p); }
                                }),
                              )
                            : const Icon(Icons.cleaning_services_outlined, color: SentinelColors.high, size: 18),
                        title: Text(
                          '${u['file_name'] ?? 'clutter'} (${_formatBytes((u['file_size_bytes'] as num?)?.toInt() ?? 0)})',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                        subtitle: Text('[${u['location_scope'] ?? 'host'}] ${u['category'] ?? ''} • ${u['reason'] ?? ''}'),
                        trailing: u['auto_removable'] == true && u['file_path'] != null
                            ? TextButton(
                                onPressed: () => _removeUnwantedFiles(paths: [u['file_path'].toString()]),
                                child: const Text('Remove', style: TextStyle(color: SentinelColors.critical)),
                              )
                            : _PillBadge('REVIEW', SentinelColors.textMuted),
                      ),
                    ),
                  for (final a in unwantedApps.take(6))
                    ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      leading: const Icon(Icons.apps_outage_rounded, color: SentinelColors.high, size: 18),
                      title: Text((a['app_name'] ?? 'App').toString(), maxLines: 1, overflow: TextOverflow.ellipsis),
                      subtitle: Text('${a['publisher'] ?? a['source']} • ${a['reason'] ?? ''}'),
                      trailing: a['terminable'] == true && a['pid'] != null
                          ? TextButton(
                              onPressed: () => _killProcess((a['pid'] as num).toInt()),
                              child: const Text('End App', style: TextStyle(color: SentinelColors.critical)),
                            )
                          : _PillBadge((a['status'] ?? 'pua').toString().toUpperCase(), SentinelColors.high),
                    ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        // 1C. NETWORK PORT SCANNER (AUTO-REVOKE), MTD IP ROTATION & SYSTEM STABILITY
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Network Port Defense, MTD IP Rotation & System Stability',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    _PillBadge(
                      'Stability: ${((_networkDefense['stability'] as Map?)?['stability_score']) ?? 100}/100',
                      SentinelColors.safe,
                    ),
                    _PillBadge(
                      'Service IP: ${((_networkDefense['mtd_state'] as Map?)?['active_ip']) ?? '127.0.0.1'}:${((_networkDefense['mtd_state'] as Map?)?['active_port']) ?? 8000}',
                      SentinelColors.cyan,
                    ),
                    _PillBadge(
                      'CPU ${((_networkDefense['stability'] as Map?)?['cpu_percent']) ?? '--'}% • RAM ${((_networkDefense['stability'] as Map?)?['memory_percent']) ?? '--'}%',
                      SentinelColors.purple,
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      onPressed: _netDefBusy ? null : () => _runNetworkPortScan(autoRevoke: true),
                      icon: const Icon(Icons.radar_rounded, size: 16),
                      label: Text(_netDefBusy ? 'Working...' : 'Scan Ports & Auto-Revoke'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _netDefBusy ? null : _rotateMtdEndpoint,
                      icon: const Icon(Icons.sync_lock_rounded, size: 16),
                      label: const Text('Rotate Service IP & Port'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        if (sres != null) ...[
          const SizedBox(height: 14),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      const Text(
                        'File-to-File & App-by-App Audit',
                        style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                      ),
                      ChoiceChip(
                        label: Text('Files (${scannedFilesList.length})'),
                        selected: _scanDetailTab == 'files',
                        onSelected: (_) => setState(() => _scanDetailTab = 'files'),
                      ),
                      ChoiceChip(
                        label: Text('Apps (${appsList.length})'),
                        selected: _scanDetailTab == 'apps',
                        onSelected: (_) => setState(() => _scanDetailTab = 'apps'),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  if (_scanDetailTab == 'files') ...[
                    if (scannedFilesList.isEmpty)
                      Text('No inspected files in scan.', style: TextStyle(fontSize: 12, color: SentinelColors.textMuted))
                    else
                      for (final sf in scannedFilesList.take(20))
                        ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          title: Text(
                            '${sf['file_name'] ?? 'file'} (${_formatBytes((sf['file_size_bytes'] as num?)?.toInt() ?? 0)})',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          subtitle: Text(
                            '[${sf['location_scope'] ?? 'protected'}] ${sf['magic_label'] ?? ''} • ${sf['threat_category'] ?? 'Clean'}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          trailing: _PillBadge(
                            (sf['status'] ?? 'clean').toString().toUpperCase(),
                            sf['status'] == 'virus'
                                ? SentinelColors.critical
                                : (sf['status'] == 'threat' || sf['status'] == 'unwanted'
                                    ? SentinelColors.high
                                    : SentinelColors.safe),
                          ),
                        ),
                  ] else ...[
                    if (appsList.isEmpty)
                      Text('No applications audited in scan.', style: TextStyle(fontSize: 12, color: SentinelColors.textMuted))
                    else
                      for (final ap in appsList.take(25))
                        ListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          title: Text((ap['app_name'] ?? 'App').toString(), maxLines: 1, overflow: TextOverflow.ellipsis),
                          subtitle: Text(
                            '${ap['source'] == 'running_process' ? 'Running (PID ${ap['pid'] ?? '-'})' : 'Installed'} • ${ap['reason'] ?? ''}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          trailing: _PillBadge(
                            (ap['status'] ?? 'trusted').toString().replaceAll('_', ' ').toUpperCase(),
                            ap['status'] == 'threat'
                                ? SentinelColors.critical
                                : ((ap['status'] == 'unwanted_pua' || ap['status'] == 'watched_dlp')
                                    ? SentinelColors.high
                                    : SentinelColors.safe),
                          ),
                        ),
                  ],
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    const Expanded(
                      child: Text(
                        'Mobile File Virus & PII Scanner',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                      ),
                    ),
                    const SizedBox(width: 8),
                    OutlinedButton(
                      onPressed: () => _cleanupHistory('file_scans'),
                      child: Text('Clear (${_scanHistory.length})'),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  'Pick any PDF, APK, ZIP, or document from your phone to detect viruses, header spoofing, and PII.',
                  style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                ),
                const SizedBox(height: 10),
                if (_scanningFile) ...[
                  const LinearProgressIndicator(),
                  const SizedBox(height: 8),
                ],
                ElevatedButton.icon(
                  onPressed: _scanningFile ? null : _pickAndScanRealFile,
                  icon: const Icon(Icons.upload_file_rounded, size: 18),
                  label: Text(_scanningFile ? 'Scanning File...' : 'Pick & Scan File'),
                ),
                if (_latestScan != null) ...[
                  const SizedBox(height: 10),
                  Text(
                    '${_latestScan!.fileName}: ${_latestScan!.verdict.toUpperCase()} (${_latestScan!.threatScore}/100) • ${_latestScan!.threatCategory}',
                    style: TextStyle(
                      fontWeight: FontWeight.w600,
                      color: _latestScan!.verdict == 'clean' ? SentinelColors.safe : SentinelColors.critical,
                    ),
                  ),
                  if (_latestScan!.recommendation.isNotEmpty)
                    Padding(
                      padding: const EdgeInsets.only(top: 4),
                      child: Text(
                        _latestScan!.recommendation,
                        style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                      ),
                    ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    const Expanded(
                      child: Text(
                        'URL & Phishing Link Guard',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                      ),
                    ),
                    const SizedBox(width: 8),
                    OutlinedButton(
                      onPressed: () => _cleanupHistory('link_scans'),
                      child: Text('Clear (${_linkHistory.length})'),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _linkController,
                        decoration: const InputDecoration(
                          hintText: 'https://example.com or suspicious link...',
                          isDense: true,
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    ElevatedButton(
                      onPressed: _scanningLink ? null : _runLinkScan,
                      child: Text(_scanningLink ? '...' : 'Scan Link'),
                    ),
                  ],
                ),
                if (_latestLink != null) ...[
                  const SizedBox(height: 10),
                  Text(
                    '${_latestLink!.verdict.toUpperCase()} (${_latestLink!.threatScore}/100) • ${_latestLink!.threatCategory}',
                    style: TextStyle(
                      fontWeight: FontWeight.w600,
                      color: _latestLink!.verdict == 'clean' ? SentinelColors.safe : SentinelColors.critical,
                    ),
                  ),
                ],
                for (final item in _linkHistory.take(5))
                  ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    leading: Icon(
                      item.verdict == 'clean' ? Icons.verified_outlined : Icons.link_off_rounded,
                      color: item.verdict == 'clean' ? SentinelColors.safe : SentinelColors.critical,
                    ),
                    title: Text(item.host.isNotEmpty ? item.host : item.url, maxLines: 1, overflow: TextOverflow.ellipsis),
                    subtitle: Text('${item.verdict.toUpperCase()} • ${item.threatScore}/100 • ${item.threatCategory}'),
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Quarantine Vault (${_vaultItems.length} isolated files)',
                  style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                if (_vaultItems.isEmpty)
                  Text(
                    'Quarantine Vault is clean. AI-detected viruses in protected_files/ are isolated here automatically.',
                    style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                  )
                else
                  for (final v in _vaultItems)
                    ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      leading: const Icon(Icons.lock_outline_rounded, color: SentinelColors.high),
                      title: Text(v.fileName, maxLines: 1, overflow: TextOverflow.ellipsis),
                      subtitle: Text('${v.fileSizeBytes} bytes • ${v.sha256.length >= 12 ? v.sha256.substring(0, 12) : v.sha256}...'),
                      trailing: Wrap(
                        spacing: 6,
                        children: [
                          TextButton(
                            onPressed: () => _restoreVaultFile(v.fileName),
                            child: const Text('Restore'),
                          ),
                          TextButton(
                            onPressed: () => _deleteVaultFile(v.fileName),
                            child: const Text('Delete', style: TextStyle(color: SentinelColors.critical)),
                          ),
                        ],
                      ),
                    ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildDataVaultTab() {
    final devicesList = _analytics?.devices ?? [];
    final selectedDev = _dpSelectedDeviceId.isNotEmpty
        ? _dpSelectedDeviceId
        : (devicesList.isNotEmpty ? devicesList.first.deviceId : 'ROGUE-UNKNOWN-PC');

    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    const Text(
                      'Self-Protecting Files & Intelligent Data Vault',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                    ),
                    _PillBadge('AES-256-GCM .sdlp', SentinelColors.safe),
                    _PillBadge('Zero-Trust Access', SentinelColors.cyan),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  'Encrypt confidential files into portable .sdlp containers. Protection follows every copied file and requires verified device + user Zero-Trust approval to open.',
                  style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _dpFileNameCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Document Filename',
                    isDense: true,
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _dpContentCtrl,
                  maxLines: 3,
                  decoration: const InputDecoration(
                    labelText: 'Confidential Content (Auto-Classified & Encrypted)',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 12,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    FilterChip(
                      label: const Text('Block Copy/Print/Export'),
                      selected: _dpBlockCopy,
                      onSelected: (v) => setState(() => _dpBlockCopy = v),
                    ),
                    FilterChip(
                      label: const Text('Tokenize Sandbox'),
                      selected: _dpTokenizeOnOpen,
                      onSelected: (v) => setState(() => _dpTokenizeOnOpen = v),
                    ),
                    ElevatedButton.icon(
                      onPressed: _dpBusy
                          ? null
                          : () async {
                              setState(() => _dpBusy = true);
                              try {
                                final saved = await widget.apiClient.protectTextFile(
                                  fileName: _dpFileNameCtrl.text.trim().isEmpty ? 'Protected_Doc.txt' : _dpFileNameCtrl.text.trim(),
                                  contentText: _dpContentCtrl.text,
                                  blockCopyPrintDownload: _dpBlockCopy,
                                );
                                if (!mounted) return;
                                setState(() {
                                  _dpVaultStatusMsg = 'Sealed ${saved.originalName} (${saved.classification.toUpperCase()}) -> ${saved.fileId}';
                                  _dpBusy = false;
                                });
                                await _loadData(silent: true);
                              } catch (err) {
                                if (!mounted) return;
                                setState(() {
                                  _dpVaultStatusMsg = 'Protect error: $err';
                                  _dpBusy = false;
                                });
                              }
                            },
                      icon: const Icon(Icons.lock_outline, size: 17),
                      label: const Text('Protect & Seal (.sdlp)'),
                    ),
                  ],
                ),
                if (_dpVaultStatusMsg != null) ...[
                  const SizedBox(height: 8),
                  Text(_dpVaultStatusMsg!, style: TextStyle(fontSize: 12, color: SentinelColors.cyan)),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Encrypted Vault Inventory & Zero-Trust Opener',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Text('Opening Device:', style: TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
                    SizedBox(
                      width: 225,
                      child: DropdownButton<String>(
                        isExpanded: true,
                        value: devicesList.any((d) => d.deviceId == selectedDev) ? selectedDev : 'ROGUE-UNKNOWN-PC',
                        items: [
                          for (final d in devicesList)
                            DropdownMenuItem(
                              value: d.deviceId,
                              child: Text('${d.deviceName} (${d.status.toUpperCase()})', overflow: TextOverflow.ellipsis),
                            ),
                          const DropdownMenuItem(
                            value: 'ROGUE-UNKNOWN-PC',
                            child: Text('ROGUE-UNKNOWN-PC (Unregistered)', overflow: TextOverflow.ellipsis),
                          ),
                        ],
                        onChanged: (v) {
                          if (v != null) setState(() => _dpSelectedDeviceId = v);
                        },
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                if (_protectedFiles.isEmpty)
                  Text(
                    'No self-protecting files sealed yet. Protect a document above to test Zero-Trust & Secure Sandbox.',
                    style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                  )
                else
                  for (final f in _protectedFiles)
                    Container(
                      margin: const EdgeInsets.only(bottom: 10),
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: SentinelColors.bg,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(
                          color: f.isRevoked ? SentinelColors.critical : (f.isVaultLocked ? SentinelColors.high : SentinelColors.border),
                        ),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Expanded(
                                child: Text(
                                  '${f.originalName} (v${f.keyVersion})',
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 13),
                                ),
                              ),
                              _PillBadge(
                                f.isRevoked ? 'REVOKED' : (f.isVaultLocked ? 'LOCKED' : f.classification.toUpperCase()),
                                f.isRevoked ? SentinelColors.critical : (f.isVaultLocked ? SentinelColors.high : SentinelColors.safe),
                              ),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(
                            'ID: ${f.fileId} • Trust >= ${f.minDeviceTrustScore}',
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                          ),
                          const SizedBox(height: 8),
                          Wrap(
                            spacing: 6,
                            runSpacing: 6,
                            children: [
                              ElevatedButton(
                                onPressed: () async {
                                  final sbx = await widget.apiClient.openProtectedFile(
                                    fileId: f.fileId,
                                    deviceId: selectedDev,
                                    tokenizeOutput: _dpTokenizeOnOpen,
                                  );
                                  if (!mounted) return;
                                  await _showSandboxViewerDialog(sbx);
                                  await _loadData(silent: true);
                                },
                                child: const Text('Open Sandbox'),
                              ),
                              OutlinedButton(
                                onPressed: () async {
                                  await widget.apiClient.lockVaultFile(f.fileId, !f.isVaultLocked);
                                  await _loadData(silent: true);
                                },
                                child: Text(f.isVaultLocked ? 'Unlock' : 'Lock'),
                              ),
                              OutlinedButton(
                                onPressed: () async {
                                  await widget.apiClient.grantTempAccess60s(f.fileId);
                                  if (!mounted) return;
                                  setState(() => _dpVaultStatusMsg = 'Granted 60s temp access to ${f.originalName}');
                                  await _loadData(silent: true);
                                },
                                child: const Text('60s Temp'),
                              ),
                              OutlinedButton(
                                onPressed: () async {
                                  await widget.apiClient.rotateProtectedFileKey(f.fileId);
                                  await _loadData(silent: true);
                                },
                                child: const Text('Rotate Key'),
                              ),
                              OutlinedButton(
                                onPressed: () async {
                                  if (f.isRevoked) {
                                    await widget.apiClient.restoreProtectedFile(f.fileId);
                                  } else {
                                    await widget.apiClient.revokeProtectedFile(f.fileId);
                                  }
                                  await _loadData(silent: true);
                                },
                                child: Text(f.isRevoked ? 'Restore Access' : 'Revoke Access'),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Intelligent Data Tokenization & Immutable Backups', style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _dpTokenizeCtrl,
                        decoration: const InputDecoration(
                          hintText: 'Paste text with Aadhaar / PAN / Cards / API Key',
                          isDense: true,
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    ElevatedButton(
                      onPressed: () async {
                        final res = await widget.apiClient.tokenizeText(_dpTokenizeCtrl.text);
                        if (!mounted) return;
                        setState(() {
                          _dpTokenResult = res;
                          _dpDetokText = null;
                        });
                      },
                      child: const Text('Tokenize'),
                    ),
                  ],
                ),
                if (_dpTokenResult != null) ...[
                  const SizedBox(height: 8),
                  SelectableText(
                    _dpTokenResult!.tokenizedText,
                    style: TextStyle(fontSize: 12, color: SentinelColors.cyan),
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final t in _dpTokenResult!.tokens)
                        ActionChip(
                          label: Text('Resolve ${t['token'] ?? ''}'),
                          onPressed: () async {
                            try {
                              final raw = await widget.apiClient.detokenizeValue(t['token'] ?? '');
                              if (!mounted) return;
                              setState(() => _dpDetokText = '${t['token']} -> $raw');
                            } catch (e) {
                              if (!mounted) return;
                              setState(() => _dpDetokText = 'Denied: $e');
                            }
                          },
                        ),
                    ],
                  ),
                ],
                if (_dpDetokText != null) ...[
                  const SizedBox(height: 6),
                  Text(_dpDetokText!, style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: SentinelColors.safe)),
                ],
                const Divider(height: 24),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Text('Immutable Snapshots (${_immutableBackups.length})', style: const TextStyle(fontWeight: FontWeight.bold)),
                    OutlinedButton.icon(
                      onPressed: () async {
                        final msg = await widget.apiClient.createSystemBackup();
                        if (!mounted) return;
                        setState(() => _dpVaultStatusMsg = msg);
                        await _loadData(silent: true);
                      },
                      icon: const Icon(Icons.backup_outlined, size: 17),
                      label: const Text('Create Backup'),
                    ),
                  ],
                ),
                for (final b in _immutableBackups.take(4))
                  ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    title: Text('v${b.versionNumber}: ${b.backupName}', maxLines: 1, overflow: TextOverflow.ellipsis),
                    subtitle: Text('${b.tamperStatus.toUpperCase()} • ${b.sha256.length >= 12 ? b.sha256.substring(0, 12) : b.sha256}...'),
                    trailing: OutlinedButton(
                      onPressed: () async {
                        final v = await widget.apiClient.verifyImmutableBackup(b.id);
                        if (!mounted) return;
                        setState(() => _dpVaultStatusMsg = v.message ?? v.tamperStatus);
                        await _loadData(silent: true);
                      },
                      child: const Text('Verify'),
                    ),
                  ),
                if (_dataAccessLogs.isNotEmpty) ...[
                  const Divider(height: 20),
                  Text('Recent Zero-Trust Access Log (${_dataAccessLogs.length})', style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 12)),
                  for (final lg in _dataAccessLogs.take(5))
                    Padding(
                      padding: const EdgeInsets.only(top: 4),
                      child: Row(
                        children: [
                          Expanded(
                            child: Text(
                              '${lg.username} @ ${lg.deviceId} (${lg.action})',
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                            ),
                          ),
                          _PillBadge(lg.allowed ? 'ALLOW' : 'DENY', lg.allowed ? SentinelColors.safe : SentinelColors.critical),
                        ],
                      ),
                    ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    const Text(
                      'Active Data Protection Engine',
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                    ),
                    _PillBadge(
                      _activeOverview?.usbPolicyMode ?? 'controlled_demo',
                      SentinelColors.cyan,
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  'USB Write Guard, SHA-256 Data Tampering Detection, Clean-Version Recovery & Approved Application Gate.',
                  style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                ),
                if (_apStatusMsg != null) ...[
                  const SizedBox(height: 8),
                  Text(_apStatusMsg!, style: TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: SentinelColors.cyan)),
                ],
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    OutlinedButton.icon(
                      onPressed: () async {
                        final msg = await widget.apiClient.testUsbWriteAttempt(usbId: 'USB-UNKNOWN-99');
                        if (!mounted) return;
                        setState(() => _apStatusMsg = msg);
                        await _loadData(silent: true);
                      },
                      icon: const Icon(Icons.usb_off_rounded, size: 17),
                      label: const Text('Test Blocked USB Write'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () async {
                        final base = await widget.apiClient.createIntegrityBaseline('Trusted_Payroll_Master.txt');
                        if (!mounted) return;
                        setState(() => _apStatusMsg = 'Baselined ${base.fileName} (${base.originalSha256.substring(0, 12)}...)');
                        await _loadData(silent: true);
                      },
                      icon: const Icon(Icons.verified_outlined, size: 17),
                      label: const Text('Baseline Doc Hash'),
                    ),
                  ],
                ),
                if ((_activeOverview?.usbDevices ?? []).isNotEmpty) ...[
                  const Divider(height: 18),
                  const Text('USB Drives Policy', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 12)),
                  for (final u in _activeOverview!.usbDevices.take(4))
                    ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      title: Text('${u.usbId} (${u.driveLetter})', maxLines: 1, overflow: TextOverflow.ellipsis),
                      subtitle: Text('Blocked writes: ${u.blockedAttempts}'),
                      trailing: OutlinedButton(
                        onPressed: () async {
                          final next = u.status == 'approved' ? 'blocked' : 'approved';
                          await widget.apiClient.setUsbDeviceStatus(u.usbId, next);
                          await _loadData(silent: true);
                        },
                        child: Text(u.status == 'approved' ? 'Block' : 'Approve'),
                      ),
                    ),
                ],
                if ((_activeOverview?.integrityBaselines ?? []).isNotEmpty) ...[
                  const Divider(height: 18),
                  const Text('File Integrity & Auto-Recovery', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 12)),
                  for (final b in _activeOverview!.integrityBaselines.take(4))
                    Container(
                      margin: const EdgeInsets.only(top: 6),
                      padding: const EdgeInsets.all(8),
                      decoration: BoxDecoration(
                        color: SentinelColors.bg,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(
                          color: b.integrityStatus == 'trusted' ? SentinelColors.safe : SentinelColors.critical,
                        ),
                      ),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Expanded(
                                child: Text(b.fileName, overflow: TextOverflow.ellipsis, style: const TextStyle(fontWeight: FontWeight.bold, fontSize: 12)),
                              ),
                              _PillBadge(b.integrityStatus.toUpperCase(), b.integrityStatus == 'trusted' ? SentinelColors.safe : SentinelColors.critical),
                            ],
                          ),
                          const SizedBox(height: 4),
                          Text(
                            'Orig: ${b.originalSha256.length >= 12 ? b.originalSha256.substring(0, 12) : b.originalSha256} • Curr: ${b.currentSha256.length >= 12 ? b.currentSha256.substring(0, 12) : b.currentSha256}',
                            style: TextStyle(fontSize: 10, color: SentinelColors.textMuted),
                          ),
                          const SizedBox(height: 6),
                          Wrap(
                            spacing: 6,
                            runSpacing: 6,
                            children: [
                              OutlinedButton(
                                onPressed: () async {
                                  final t = await widget.apiClient.simulateTamper(b.id);
                                  if (!mounted) return;
                                  setState(() => _apStatusMsg = t.alertTitle ?? 'Tamper detected: ${t.integrityStatus}');
                                  await _loadData(silent: true);
                                },
                                child: const Text('Simulate Tamper'),
                              ),
                              ElevatedButton(
                                onPressed: () async {
                                  final r = await widget.apiClient.recoverIntegrity(b.id);
                                  if (!mounted) return;
                                  setState(() => _apStatusMsg = r.message ?? 'Recovered ${r.fileName}');
                                  await _loadData(silent: true);
                                },
                                child: const Text('Recover Clean'),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                ],
                const Divider(height: 18),
                const Text('Approved vs Unapproved Application Gate', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 12)),
                const SizedBox(height: 6),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    SizedBox(
                      width: 220,
                      child: DropdownButton<String>(
                        isExpanded: true,
                        value: _apAppName,
                        items: const [
                          DropdownMenuItem(value: 'sentineldlp_secure_viewer', child: Text('sentineldlp_secure_viewer (Approved)', overflow: TextOverflow.ellipsis)),
                          DropdownMenuItem(value: 'notepad.exe', child: Text('notepad.exe (Approved)', overflow: TextOverflow.ellipsis)),
                          DropdownMenuItem(value: 'unapproved_viewer.exe', child: Text('unapproved_viewer.exe (Blocked)', overflow: TextOverflow.ellipsis)),
                          DropdownMenuItem(value: 'rclone.exe', child: Text('rclone.exe (Blocked)', overflow: TextOverflow.ellipsis)),
                        ],
                        onChanged: (v) {
                          if (v != null) setState(() => _apAppName = v);
                        },
                      ),
                    ),
                    ElevatedButton(
                      onPressed: () async {
                        final msg = await widget.apiClient.checkAppAccess(_apAppName);
                        if (!mounted) return;
                        setState(() => _apStatusMsg = msg);
                        await _loadData(silent: true);
                      },
                      child: const Text('Test App Access'),
                    ),
                  ],
                ),
                const Divider(height: 18),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    _PillBadge('Exposed Plaintext: $_exposureCount', _exposureCount > 0 ? SentinelColors.critical : SentinelColors.safe),
                    _PillBadge('Shadow IT Apps: $_shadowAppCount', _shadowAppCount > 0 ? SentinelColors.high : SentinelColors.safe),
                    _PillBadge(
                      'Browser Guards: ${_browserExtStatus['online_count'] ?? 0}/${_browserExtStatus['total_registered'] ?? 0}',
                      ((_browserExtStatus['online_count'] as int? ?? 0) > 0) ? SentinelColors.safe : SentinelColors.textMuted,
                    ),
                    OutlinedButton.icon(
                      onPressed: () async {
                        final targetDev = _targetScanDeviceId.isNotEmpty
                            ? _targetScanDeviceId
                            : (_thisDevice?.deviceId ?? '');
                        final msg = await widget.apiClient.checkBrowserUpload(deviceId: targetDev);
                        if (!mounted) return;
                        setState(() => _apStatusMsg = msg);
                        await _loadData(silent: true);
                      },
                      icon: const Icon(Icons.public_off_rounded, size: 16),
                      label: const Text('Test Browser Upload DLP'),
                    ),
                  ],
                ),
                if (((_browserExtStatus['extensions'] as List<dynamic>?) ?? []).isNotEmpty) ...[
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (final rawExt in ((_browserExtStatus['extensions'] as List<dynamic>?) ?? []).take(6))
                        if (rawExt is Map)
                          _PillBadge(
                            '${(rawExt['device_name']?.toString().isNotEmpty ?? false) ? rawExt['device_name'] : rawExt['extension_id']} (${(rawExt['health'] ?? 'online').toString().toUpperCase()})',
                            (rawExt['health'] == 'online') ? SentinelColors.safe : SentinelColors.high,
                          ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        _buildKernelOsCard(),
      ],
    );
  }

  Widget _buildKernelOsCard() {
    return KernelOsSecurityCard(
      posture: _kernelPosture,
      liveTelemetry: _kernelLive,
      fileController: _kernelFileCtrl,
      ipController: _kernelIpCtrl,
      busy: _kernelBusy,
      statusMessage: _kernelStatusMsg,
      onScanFile: () async {
        setState(() => _kernelBusy = true);
        try {
          final msg = await widget.apiClient.scanKernelDefenderFile(_kernelFileCtrl.text.trim());
          if (!mounted) return;
          setState(() => _kernelStatusMsg = msg);
        } catch (e) {
          if (mounted) setState(() => _kernelStatusMsg = 'Scan error: $e');
        } finally {
          if (mounted) setState(() => _kernelBusy = false);
        }
      },
      onBlockIp: () async {
        setState(() => _kernelBusy = true);
        try {
          final msg = await widget.apiClient.blockKernelFirewall(_kernelIpCtrl.text.trim());
          if (!mounted) return;
          setState(() => _kernelStatusMsg = msg);
          await _loadData(silent: true);
        } catch (e) {
          if (mounted) setState(() => _kernelStatusMsg = 'Firewall error: $e');
        } finally {
          if (mounted) setState(() => _kernelBusy = false);
        }
      },
      onDeleteRule: (ruleName) async {
        final msg = await widget.apiClient.deleteKernelFirewallRule(ruleName);
        if (!mounted) return;
        setState(() => _kernelStatusMsg = msg);
        await _loadData(silent: true);
      },
    );
  }

  Future<void> _showSandboxViewerDialog(SecureViewerSession session) async {
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: SentinelColors.surface,
        title: Row(
          children: [
            Icon(
              session.allowed ? Icons.verified_user_rounded : Icons.gpp_bad_rounded,
              color: session.allowed ? SentinelColors.safe : SentinelColors.critical,
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                session.allowed ? 'Secure Sandbox: ${session.originalName}' : 'Zero-Trust Access DENIED',
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
        content: SizedBox(
          width: 480,
          child: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                if (!session.allowed)
                  Text(
                    session.denialReason ?? 'Access denied.',
                    style: const TextStyle(color: SentinelColors.critical, fontWeight: FontWeight.bold),
                  )
                else ...[
                  if (session.watermarkBanner != null)
                    Container(
                      padding: const EdgeInsets.all(8),
                      margin: const EdgeInsets.only(bottom: 8),
                      decoration: BoxDecoration(
                        color: SentinelColors.high.withValues(alpha: 0.14),
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: SentinelColors.high),
                      ),
                      child: Text(
                        session.watermarkBanner!,
                        style: const TextStyle(fontSize: 11, color: SentinelColors.high),
                      ),
                    ),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      if (session.restrictions['copy_blocked'] == true) _PillBadge('COPY BLOCKED', SentinelColors.critical),
                      if (session.restrictions['print_blocked'] == true) _PillBadge('PRINT BLOCKED', SentinelColors.critical),
                      _PillBadge('AUTO-LOCK ${session.autoLockSeconds}s', SentinelColors.cyan),
                    ],
                  ),
                  const SizedBox(height: 10),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: SentinelColors.bg,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: SentinelColors.primary),
                    ),
                    child: Text(
                      session.renderedContent ?? '',
                      style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                    ),
                  ),
                ],
                const SizedBox(height: 10),
                for (final c in session.checks)
                  Padding(
                    padding: const EdgeInsets.only(bottom: 4),
                    child: Text(
                      '${c.passed ? "PASS" : "DENY"} [${c.check}]: ${c.detail}',
                      style: TextStyle(fontSize: 11, color: c.passed ? SentinelColors.safe : SentinelColors.critical),
                    ),
                  ),
              ],
            ),
          ),
        ),
        actions: [
          ElevatedButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Lock & Close'),
          ),
        ],
      ),
    );
  }

  Widget _buildWorkflowsAndIntelTab() {
    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    const Expanded(
                      child: Text(
                        'Automated DLP Workflows & Playbooks',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                      ),
                    ),
                    TextButton(
                      onPressed: () => _cleanupHistory('workflows_stats'),
                      child: const Text('Reset Counters'),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                if (_workflows.isEmpty)
                  Text('No workflows loaded yet.', style: TextStyle(fontSize: 12, color: SentinelColors.textMuted))
                else ...[
                  CheckboxListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    value: _workflows.isNotEmpty && _workflows.every((w) => _selectedWorkflowIds.contains(w.id)),
                    title: Text(
                      'Select All Playbooks (${_selectedWorkflowIds.length}/${_workflows.length})',
                      style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
                    ),
                    onChanged: (v) => setState(() {
                      for (final w in _workflows) {
                        if (v == true) { _selectedWorkflowIds.add(w.id); }
                        else { _selectedWorkflowIds.remove(w.id); }
                      }
                    }),
                  ),
                  if (_selectedWorkflowIds.isNotEmpty)
                    Wrap(
                      spacing: 8,
                      children: [
                        FilledButton(
                          onPressed: () async {
                            for (final wf in _workflows.where((w) => _selectedWorkflowIds.contains(w.id))) {
                              await widget.apiClient.toggleWorkflow(wf.id, true);
                            }
                            setState(() => _selectedWorkflowIds.clear());
                            await _loadData(silent: true);
                          },
                          child: const Text('Enable Selected'),
                        ),
                        OutlinedButton(
                          onPressed: () async {
                            for (final wf in _workflows.where((w) => _selectedWorkflowIds.contains(w.id))) {
                              await widget.apiClient.toggleWorkflow(wf.id, false);
                            }
                            setState(() => _selectedWorkflowIds.clear());
                            await _loadData(silent: true);
                          },
                          child: const Text('Disable Selected'),
                        ),
                      ],
                    ),
                  for (final wf in _workflows)
                    Container(
                      margin: const EdgeInsets.only(bottom: 4),
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(
                          color: _selectedWorkflowIds.contains(wf.id) ? SentinelColors.primary : Colors.transparent,
                        ),
                      ),
                      child: SwitchListTile(
                        contentPadding: const EdgeInsets.symmetric(horizontal: 4),
                        secondary: Checkbox(
                          value: _selectedWorkflowIds.contains(wf.id),
                          onChanged: (v) => setState(() {
                            if (v == true) { _selectedWorkflowIds.add(wf.id); }
                            else { _selectedWorkflowIds.remove(wf.id); }
                          }),
                        ),
                        value: wf.enabled,
                        onChanged: (val) => _toggleWorkflow(wf, val),
                        title: Text(wf.name, style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w600)),
                        subtitle: Text('${wf.triggerCondition}\nTriggered: ${wf.triggerCount}x • ${wf.actionDescription}', style: const TextStyle(fontSize: 11)),
                      ),
                    ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  '4-Layer AI & ML Prevention Stack',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                const Text('1. Presidio + spaCy + Verhoeff/PAN/IFSC PII (45%)', style: TextStyle(fontSize: 12)),
                const Text('2. TF-IDF + LogisticRegression Content ML (30%)', style: TextStyle(fontSize: 12)),
                const Text('3. StandardScaler + IsolationForest Anomaly (25%)', style: TextStyle(fontSize: 12)),
                const Text('4. AI Malware & Spoofing Auto-Quarantine Vault', style: TextStyle(fontSize: 12, color: SentinelColors.safe)),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Expanded(
                      child: Text(
                        'Threat-Intel Feeds & IOC Blocklist (${_iocs.length})',
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                      ),
                    ),
                    TextButton(
                      onPressed: () => _cleanupHistory('threat_intel'),
                      child: const Text('Clear'),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                if (_syncingIntel) const LinearProgressIndicator(),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    _PillBadge('Data Breaches (HIBP)', SentinelColors.purple),
                    _PillBadge('Malware (URLhaus)', SentinelColors.critical),
                    _PillBadge('Phishing (OpenPhish)', SentinelColors.high),
                    _PillBadge('Active Threats (CISA)', SentinelColors.cyan),
                  ],
                ),
                const SizedBox(height: 8),
                ElevatedButton.icon(
                  onPressed: _syncingIntel ? null : _syncThreatIntel,
                  icon: const Icon(Icons.sync_rounded, size: 18),
                  label: Text(_syncingIntel ? 'Syncing All 4 Threat Feeds...' : 'Sync All 4 Threat Feeds (Breaches, Malware, Phishing, Threats)'),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    DropdownButton<String>(
                      value: _iocType,
                      items: const [
                        DropdownMenuItem(value: 'domain', child: Text('Domain')),
                        DropdownMenuItem(value: 'url', child: Text('URL')),
                        DropdownMenuItem(value: 'sha256', child: Text('SHA-256')),
                        DropdownMenuItem(value: 'cve', child: Text('CVE')),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _iocType = v);
                      },
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: TextField(
                        controller: _iocValueController,
                        decoration: const InputDecoration(
                          hintText: 'Domain, URL, or SHA-256...',
                          isDense: true,
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    ElevatedButton(onPressed: _addCustomIoc, child: const Text('+ Block')),
                  ],
                ),
                const SizedBox(height: 10),
                for (final ioc in _iocs.take(15))
                  ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    title: Text(ioc.iocValue, maxLines: 1, overflow: TextOverflow.ellipsis),
                    subtitle: Text('${ioc.iocType.toUpperCase()} • ${ioc.malwareFamily} • ${ioc.source}'),
                    trailing: IconButton(
                      icon: const Icon(Icons.delete_outline, color: SentinelColors.critical, size: 18),
                      onPressed: () => _deleteIoc(ioc.id),
                    ),
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Digital Honeyfiles & Deception (${_honeyfiles.length})',
                  style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                Text(
                  'Deploy synthetic decoy traps in protected_files/. Any copy, move, or scan triggers Priority-100 Deception Alert (T1005).',
                  style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    SizedBox(
                      width: 220,
                      child: DropdownButton<String>(
                        isExpanded: true,
                        value: _honeyDecoyType,
                        items: const [
                          DropdownMenuItem(value: 'confidential_doc', child: Text('Confidential Doc', overflow: TextOverflow.ellipsis)),
                          DropdownMenuItem(value: 'employee_db', child: Text('Employee PII DB', overflow: TextOverflow.ellipsis)),
                          DropdownMenuItem(value: 'financial_record', child: Text('Treasury Wire', overflow: TextOverflow.ellipsis)),
                          DropdownMenuItem(value: 'api_credentials', child: Text('API Secrets', overflow: TextOverflow.ellipsis)),
                        ],
                        onChanged: (v) => setState(() => _honeyDecoyType = v ?? 'confidential_doc'),
                      ),
                    ),
                    ElevatedButton.icon(
                      onPressed: () async {
                        final item = await widget.apiClient.deployHoneyfile(_honeyDecoyType);
                        if (!mounted) return;
                        ScaffoldMessenger.of(context).showSnackBar(
                          SnackBar(content: Text('Deployed ${item.fileName} (${item.canaryToken})')),
                        );
                        await _loadData(silent: true);
                      },
                      icon: const Icon(Icons.bug_report_outlined, size: 17),
                      label: const Text('Deploy Decoy'),
                    ),
                  ],
                ),
                for (final hf in _honeyfiles.take(6))
                  ListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    title: Text(hf.fileName, maxLines: 1, overflow: TextOverflow.ellipsis),
                    subtitle: Text('${hf.canaryToken} • Triggers: ${hf.triggerCount}'),
                    trailing: IconButton(
                      icon: const Icon(Icons.delete_outline, color: SentinelColors.critical, size: 18),
                      onPressed: () async {
                        await widget.apiClient.deleteHoneyfile(hf.id);
                        await _loadData(silent: true);
                      },
                    ),
                  ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    const Text(
                      'Predictive Risk & Simulation Studio',
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                    ),
                    if (_forecast != null)
                      _PillBadge(
                        '7D Risk ${_forecast!.overallPredictedRisk}/100 (${_forecast!.trendDirection})',
                        SentinelColors.forScore(_forecast!.overallPredictedRisk),
                      ),
                  ],
                ),
                const SizedBox(height: 8),
                if (_forecast != null)
                  for (final rec in _forecast!.recommendations.take(2))
                    Text('• $rec', style: TextStyle(fontSize: 11, color: SentinelColors.textMuted)),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    SizedBox(
                      width: 220,
                      child: DropdownButton<String>(
                        isExpanded: true,
                        value: _simScenario,
                        items: const [
                          DropdownMenuItem(value: 'insider_exfiltration', child: Text('Insider Exfiltration', overflow: TextOverflow.ellipsis)),
                          DropdownMenuItem(value: 'ransomware_behavior', child: Text('Ransomware Behavior', overflow: TextOverflow.ellipsis)),
                          DropdownMenuItem(value: 'usb_leakage', child: Text('USB Leakage', overflow: TextOverflow.ellipsis)),
                          DropdownMenuItem(value: 'cloud_exfiltration', child: Text('Cloud Exfiltration', overflow: TextOverflow.ellipsis)),
                          DropdownMenuItem(value: 'what_if_policy_test', child: Text('What-If Policy Test', overflow: TextOverflow.ellipsis)),
                        ],
                        onChanged: (v) => setState(() => _simScenario = v ?? 'insider_exfiltration'),
                      ),
                    ),
                    OutlinedButton.icon(
                      onPressed: () async {
                        final sim = await widget.apiClient.runSimulation(_simScenario);
                        if (!mounted) return;
                        setState(() => _simResult = sim);
                        await _loadData(silent: true);
                      },
                      icon: const Icon(Icons.play_arrow_rounded, size: 18),
                      label: const Text('Run Simulation'),
                    ),
                  ],
                ),
                if (_simResult != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    '[SIMULATED] ${_simResult!.scenario}: Score ${_simResult!.predictedRiskScore}/100 (${_simResult!.predictedSeverity.toUpperCase()})',
                    style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: SentinelColors.high),
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildGraphTab() {
    final filtered = _graphFilter == 'critical'
        ? _alerts.where((a) => a.severity == 'critical').toList()
        : _alerts;
    final devicesList = _analytics?.devices ?? [];
    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Entity & Threat Attack Graph',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                Text(
                  'Live paths from Users -> Connected Devices (Desktop, Phones & Tablets) -> Channels -> Alerts.',
                  style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  children: [
                    ChoiceChip(
                      label: Text('All Alerts (${_alerts.length})'),
                      selected: _graphFilter == 'all',
                      onSelected: (_) => setState(() => _graphFilter = 'all'),
                    ),
                    ChoiceChip(
                      label: const Text('Critical Only'),
                      selected: _graphFilter == 'critical',
                      onSelected: (_) => setState(() => _graphFilter = 'critical'),
                    ),
                    OutlinedButton(
                      onPressed: () => _cleanupHistory('events'),
                      child: const Text('Clear Graph'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        if (devicesList.isNotEmpty) ...[
          Card(
            margin: const EdgeInsets.only(bottom: 12),
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Connected User -> Device Graph Links (${devicesList.length})',
                    style: const TextStyle(fontSize: 14, fontWeight: FontWeight.bold),
                  ),
                  const SizedBox(height: 8),
                  for (final dev in devicesList)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Wrap(
                        spacing: 6,
                        runSpacing: 6,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          _PillBadge(dev.username, SentinelColors.cyan),
                          Icon(Icons.arrow_forward, size: 14, color: SentinelColors.cyan),
                          _PillBadge(dev.deviceName ?? dev.deviceId, SentinelColors.primary),
                          Icon(Icons.arrow_forward, size: 14, color: SentinelColors.textMuted),
                          _PillBadge(
                            dev.wsConnected
                                ? 'WSS Live'
                                : (dev.deviceCategory.isNotEmpty ? dev.deviceCategory : 'Endpoint'),
                            SentinelColors.safe,
                          ),
                          _PillBadge(
                            dev.isSecure ? 'SECURE' : dev.securityStatus,
                            dev.isSecure ? SentinelColors.safe : SentinelColors.critical,
                          ),
                        ],
                      ),
                    ),
                ],
              ),
            ),
          ),
        ],
        if (filtered.isEmpty)
          const Card(
            child: Padding(
              padding: EdgeInsets.all(20),
              child: Text('No active attack paths recorded yet.'),
            ),
          )
        else
          for (final al in filtered.take(15))
            Card(
              margin: const EdgeInsets.only(bottom: 10),
              child: InkWell(
                borderRadius: BorderRadius.circular(14),
                onTap: () => _openAlert(al.id, isDesktop: false),
                child: Padding(
                  padding: const EdgeInsets.all(14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Wrap(
                        spacing: 6,
                        runSpacing: 6,
                        crossAxisAlignment: WrapCrossAlignment.center,
                        children: [
                          _PillBadge(al.username ?? 'user', SentinelColors.cyan),
                          Icon(Icons.arrow_forward, size: 14, color: SentinelColors.textMuted),
                          _PillBadge(al.deviceId, SentinelColors.primary),
                          Icon(Icons.arrow_forward, size: 14, color: SentinelColors.textMuted),
                          _PillBadge('Alert #${al.id} (${al.riskScore})', SentinelColors.forSeverity(al.severity)),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text(al.title, style: TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
                    ],
                  ),
                ),
              ),
            ),
      ],
    );
  }

  Widget _buildCopilotTab() {
    final aiActive = _policy?.geminiConfigured == true;
    final aiModel = _policy?.aiModel ?? _policy?.geminiModel ?? 'gemini-4-hydrogen';
    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    const Expanded(
                      child: Text(
                        'Gemini AI Security Copilot',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                      ),
                    ),
                    const SizedBox(width: 8),
                    TextButton(
                      onPressed: () => setState(() => _copilotHistory.clear()),
                      child: const Text('Clear Chat'),
                    ),
                  ],
                ),
                Text(
                  aiActive
                      ? 'Active: Google Gemini ($aiModel) grounded in live SQLite telemetry.'
                      : 'Powered by Google Gemini (or local telemetry fallback).',
                  style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    OutlinedButton(
                      onPressed: () => _askCopilot('Scan network ports and auto-revoke attacks'),
                      child: const Text('Port Scan & Revoke'),
                    ),
                    OutlinedButton(
                      onPressed: () => _askCopilot('Rotate MTD service IP and port'),
                      child: const Text('Rotate MTD IP'),
                    ),
                    OutlinedButton(
                      onPressed: () => _askCopilot('Inspect device files, apps and unwanted clutter'),
                      child: const Text('Device Sweep'),
                    ),
                    OutlinedButton(
                      onPressed: () => _askCopilot('Sync 4 threat intel feeds for breaches and phishing'),
                      child: const Text('Sync 4 Threat Feeds'),
                    ),
                    OutlinedButton(
                      onPressed: () => _askCopilot('Summarize current security posture'),
                      child: const Text('Summarize posture'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                for (final msg in _copilotHistory)
                  Container(
                    width: double.infinity,
                    margin: const EdgeInsets.only(bottom: 10),
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: msg.isUser
                          ? SentinelColors.primary.withValues(alpha: 0.16)
                          : SentinelColors.surfaceAlt,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(
                        color: msg.isUser ? SentinelColors.primary : SentinelColors.border,
                      ),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          msg.isUser
                              ? 'You'
                              : (msg.provider == 'gemini'
                                  ? 'Gemini (${msg.model ?? "hydrogen"})'
                                  : 'AI Task Engine'),
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.bold,
                            color: msg.isUser ? SentinelColors.primary : SentinelColors.cyan,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(msg.text, style: const TextStyle(fontSize: 13)),
                        for (final h in msg.highlights)
                          Padding(
                            padding: const EdgeInsets.only(top: 4),
                            child: Text('• $h', style: TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
                          ),
                        if (msg.tasks.isNotEmpty) ...[
                          const SizedBox(height: 8),
                          for (final t in msg.tasks)
                            Container(
                              margin: const EdgeInsets.only(bottom: 6),
                              padding: const EdgeInsets.all(8),
                              decoration: BoxDecoration(
                                color: SentinelColors.surface,
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: SentinelColors.border),
                              ),
                              child: Row(
                                children: [
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        Text('⚡ ${t.title}', style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold)),
                                        Text(t.description, style: TextStyle(fontSize: 11, color: SentinelColors.textMuted)),
                                      ],
                                    ),
                                  ),
                                  const SizedBox(width: 8),
                                  FilledButton(
                                    onPressed: _copilotBusy ? null : () => _askCopilot('${t.title} (${t.taskId})', executeTask: true),
                                    child: const Text('Run Task'),
                                  ),
                                ],
                              ),
                            ),
                        ],
                        if (msg.executed != null) ...[
                          const SizedBox(height: 6),
                          Text(
                            'Executed: ${msg.executed!['summary'] ?? msg.executed!['task_id'] ?? ''}',
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.bold,
                              color: msg.executed!['ok'] == true ? SentinelColors.safe : SentinelColors.critical,
                            ),
                          ),
                        ],
                        if (msg.actions.isNotEmpty)
                          Padding(
                            padding: const EdgeInsets.only(top: 6),
                            child: Text(
                              'Recommended: ${msg.actions.join(' | ')}',
                              style: const TextStyle(fontSize: 11, color: SentinelColors.safe),
                            ),
                          ),
                      ],
                    ),
                  ),
                const SizedBox(height: 8),
                if (_copilotBusy) const LinearProgressIndicator(),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    SizedBox(
                      width: 260,
                      child: TextField(
                        controller: _copilotController,
                        decoration: const InputDecoration(
                          hintText: 'Ask or command AI Task Copilot...',
                          isDense: true,
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    ElevatedButton(
                      onPressed: _copilotBusy ? null : () => _askCopilot(_copilotController.text),
                      child: const Text('Ask & Generate Tasks'),
                    ),
                    OutlinedButton(
                      onPressed: _copilotBusy ? null : () => _askCopilot(_copilotController.text, executeTask: true),
                      child: const Text('⚡ Ask + Run'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  // =========================================================================
  // SHARED TABS: ALERTS, ANALYTICS, DEVICES, SETTINGS
  // =========================================================================
  Widget _buildAlertsTab({required bool isDesktop}) {
    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: Row(
            children: [
              for (final sev in <String?>[null, 'critical', 'high', 'medium', 'low'])
                Padding(
                  padding: const EdgeInsets.only(right: 8),
                  child: FilterChip(
                    label: Text(sev == null ? 'All Severities' : sev.toUpperCase()),
                    selected: _selectedSeverity == sev,
                    onSelected: (_) {
                      setState(() => _selectedSeverity = sev);
                      _loadData();
                    },
                  ),
                ),
              const SizedBox(width: 8),
              OutlinedButton.icon(
                onPressed: () => _cleanupHistory('alerts'),
                icon: const Icon(Icons.cleaning_services_outlined, size: 16),
                label: const Text('Clear Alerts'),
              ),
            ],
          ),
        ),
        const SizedBox(height: 8),
        if (_alerts.isNotEmpty) ...[
          Card(
            child: Padding(
              padding: const EdgeInsets.all(10),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  CheckboxListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    value: _alerts.isNotEmpty && _alerts.every((a) => _selectedAlertIds.contains(a.id)),
                    title: Text(
                      'Select All Alerts (${_selectedAlertIds.length}/${_alerts.length})',
                      style: const TextStyle(fontSize: 13, fontWeight: FontWeight.bold),
                    ),
                    onChanged: (v) => setState(() {
                      for (final a in _alerts) {
                        if (v == true) { _selectedAlertIds.add(a.id); }
                        else { _selectedAlertIds.remove(a.id); }
                      }
                    }),
                  ),
                  if (_selectedAlertIds.isNotEmpty)
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        FilledButton(onPressed: () => _bulkAlertAction('acknowledge'), child: const Text('Ack Selected')),
                        FilledButton(
                          style: FilledButton.styleFrom(backgroundColor: SentinelColors.critical),
                          onPressed: () => _bulkAlertAction('quarantine_file'),
                          child: const Text('Quarantine Selected'),
                        ),
                        FilledButton(
                          style: FilledButton.styleFrom(backgroundColor: SentinelColors.high),
                          onPressed: () => _bulkAlertAction('contain_threat'),
                          child: const Text('Contain Selected'),
                        ),
                        OutlinedButton(onPressed: () => _bulkAlertAction('block_usb'), child: const Text('Block USB')),
                        OutlinedButton(onPressed: () => _bulkAlertAction('escalate'), child: const Text('Escalate')),
                        OutlinedButton(onPressed: () => _bulkAlertAction('mark_false_positive'), child: const Text('False Positive')),
                      ],
                    ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 8),
        ],
        if (_alerts.isEmpty)
          const Card(
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: Text('No alerts match the selected filter.')),
            ),
          )
        else
          for (final alert in _alerts)
            Card(
              margin: const EdgeInsets.only(bottom: 10),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(14),
                side: BorderSide(
                  color: _selectedAlertIds.contains(alert.id) ? SentinelColors.primary : SentinelColors.border,
                  width: _selectedAlertIds.contains(alert.id) ? 2 : 1,
                ),
              ),
              child: ListTile(
                onTap: () => _openAlert(alert.id, isDesktop: isDesktop),
                leading: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Checkbox(
                      value: _selectedAlertIds.contains(alert.id),
                      onChanged: (v) => setState(() {
                        if (v == true) { _selectedAlertIds.add(alert.id); }
                        else { _selectedAlertIds.remove(alert.id); }
                      }),
                    ),
                    CircleAvatar(
                      backgroundColor: SentinelColors.forScore(alert.riskScore).withValues(alpha: 0.18),
                      child: Text(
                        '${alert.riskScore}',
                        style: TextStyle(
                          color: SentinelColors.forScore(alert.riskScore),
                          fontWeight: FontWeight.bold,
                        ),
                      ),
                    ),
                  ],
                ),
                title: Text(alert.title, maxLines: 1, overflow: TextOverflow.ellipsis),
                subtitle: Text(
                  '${alert.username ?? alert.deviceId} • ${alert.severity.toUpperCase()} • ${alert.status}',
                ),
                trailing: const Icon(Icons.chevron_right),
              ),
            ),
      ],
    );
  }

  Widget _buildAnalyticsTab() {
    final a = _analytics;
    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    const Expanded(
                      child: Text(
                        '7-Day Risk Trend (Normal vs Risky)',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                      ),
                    ),
                    const SizedBox(width: 8),
                    OutlinedButton.icon(
                      onPressed: () => _cleanupHistory('events'),
                      icon: const Icon(Icons.cleaning_services_outlined, size: 16),
                      label: const Text('Clear Trend'),
                    ),
                  ],
                ),
                const SizedBox(height: 14),
                RiskTrendChart(points: a?.riskTrend7d ?? [], height: 210),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Severity Distribution & Acquired Channel Telemetry',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 10),
                Text('Total Events: ${a?.totalEvents ?? 0} • USB Events: ${a?.usbEvents ?? 0}'),
                Text('Simulated Quarantines: ${a?.simulatedBlockedCount ?? 0} • MTTR: ${_formatMttr(a?.mttrSeconds ?? 0)}'),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    for (final entry in (a?.alertsBySeverity ?? {}).entries)
                      _PillBadge('${entry.key}: ${entry.value}', SentinelColors.forSeverity(entry.key)),
                    for (final ch in (a?.eventsByChannel ?? {}).entries)
                      _PillBadge('${ch.key}: ${ch.value}', SentinelColors.cyan),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Acquired Risk Telemetry Breakdown by Device (${(a?.deviceRiskBreakdown ?? []).length})',
                  style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                if (a == null || a.deviceRiskBreakdown.isEmpty)
                  Text('No per-device risk telemetry acquired yet.', style: TextStyle(color: SentinelColors.textMuted))
                else
                  for (final dr in a.deviceRiskBreakdown)
                    ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      title: Text(
                        '${dr['device_name'] ?? dr['device_id']} ${(dr['device_brand'] ?? '').toString().isNotEmpty ? "• ${dr['device_brand']}" : ""}',
                        style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
                      ),
                      subtitle: Text(
                        'Model: ${dr['device_model'] ?? dr['os_platform'] ?? ''} • Events: ${dr['event_count'] ?? 0} • Alerts: ${dr['alert_count'] ?? 0} • Avg Risk: ${dr['avg_risk_score'] ?? 0} • Max: ${dr['max_risk_score'] ?? 0}',
                        style: const TextStyle(fontSize: 11),
                      ),
                      trailing: _PillBadge('TRUST ${dr['trust_score'] ?? 100}', SentinelColors.safe),
                    ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Future<void> _addDriveFolder() async {
    final folder = _driveFolderCtrl.text.trim();
    if (folder.isEmpty) return;
    setState(() => _driveFolderBusy = true);
    try {
      final res = await widget.apiClient.addMonitoredFolder(folder);
      if (!mounted) return;
      _driveFolderCtrl.clear();
      setState(() => _hostDrives = res);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Added & synced monitored folder: $folder')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Add folder failed: $err'), backgroundColor: SentinelColors.critical),
        );
      }
    } finally {
      if (mounted) setState(() => _driveFolderBusy = false);
    }
  }

  Future<void> _removeDriveFolder(String folderPath) async {
    setState(() => _driveFolderBusy = true);
    try {
      final res = await widget.apiClient.removeMonitoredFolder(folderPath);
      if (!mounted) return;
      setState(() => _hostDrives = res);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Removed monitored folder: $folderPath')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Remove folder failed: $err'), backgroundColor: SentinelColors.critical),
        );
      }
    } finally {
      if (mounted) setState(() => _driveFolderBusy = false);
    }
  }

  Widget _buildDevicesTab() {
    final devices = _analytics?.devices ?? [];
    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  '+ Connect a Device (Phone, Tablet, Laptop)',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    DropdownButton<String>(
                      value: _pairDeviceType,
                      items: const [
                        DropdownMenuItem(value: 'Phone', child: Text('Phone')),
                        DropdownMenuItem(value: 'Tablet', child: Text('Tablet')),
                        DropdownMenuItem(value: 'Laptop', child: Text('Laptop')),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _pairDeviceType = v);
                      },
                    ),
                    DropdownButton<String>(
                      value: _pairOsPlatform,
                      items: const [
                        DropdownMenuItem(value: 'Android', child: Text('Android')),
                        DropdownMenuItem(value: 'iOS', child: Text('iOS')),
                        DropdownMenuItem(value: 'Windows 11', child: Text('Windows 11')),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _pairOsPlatform = v);
                      },
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _pairNameController,
                        decoration: const InputDecoration(
                          hintText: 'e.g. My Android Phone',
                          isDense: true,
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    ElevatedButton(onPressed: _generatePairLink, child: const Text('Generate Link')),
                  ],
                ),
                if (_latestPairLink != null) ...[
                  const SizedBox(height: 10),
                  SelectableText(
                    'Pair URL (${_latestPairLink!.deviceName}): ${_latestPairLink!.pairUrl}',
                    style: TextStyle(fontSize: 12, color: SentinelColors.cyan),
                  ),
                ],
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    _PillBadge(
                      _apkStatus['available'] == true
                          ? 'Android APK Ready (/download/sentineldlp.apk)'
                          : 'Android PWA Live (:8080) • APK requires SDK build',
                      _apkStatus['available'] == true ? SentinelColors.safe : SentinelColors.cyan,
                    ),
                    _PillBadge(
                      _tlsStatus['https_active'] == true ? 'HTTPS/TLS Encrypted' : 'HTTP LAN Mode',
                      _tlsStatus['https_active'] == true ? SentinelColors.safe : SentinelColors.medium,
                    ),
                    ActionChip(
                      avatar: Icon(Icons.public_rounded, size: 15, color: SentinelColors.cyan),
                      label: const Text('Open Website (/site)', style: TextStyle(fontSize: 11)),
                      onPressed: _openWebsite,
                    ),
                  ],
                ),
                const Divider(height: 20),
                const Text('Linux Host Enrollment (Ubuntu / Debian / RHEL / Kali)', style: TextStyle(fontSize: 13, fontWeight: FontWeight.bold)),
                const SizedBox(height: 4),
                Text(
                  'Uses agent/dlp_agent/linux_monitor.py (auth.log, journald, auditd, /sys/block USB, sockets & Bluetooth SPP relay):',
                  style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                ),
                const SizedBox(height: 4),
                SelectableText(
                  'python3 -m dlp_agent.enroll --server ${widget.apiClient.baseUrl} --token <INVITE_TOKEN> && python3 -m dlp_agent.main',
                  style: TextStyle(fontSize: 11, fontFamily: 'monospace', color: SentinelColors.cyan),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    const Expanded(
                      child: Text(
                        'Host Drives, USB / MTP Hardware & Monitored Folders',
                        style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                      ),
                    ),
                    _PillBadge(
                      (_hostDrives['platform'] ?? 'HOST').toString(),
                      SentinelColors.cyan,
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  'Monitors fixed disk partitions (C:, D:, E:), USB/MTP Android devices plugged over cable, and dynamically synced protected folders.',
                  style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                ),
                const SizedBox(height: 10),
                () {
                  final parts = (_hostDrives['partitions'] as List? ?? [])
                      .whereType<Map>()
                      .map((e) => Map<String, dynamic>.from(e))
                      .toList();
                  final usbHw = (_hostDrives['usb_hardware'] as List? ?? [])
                      .whereType<Map>()
                      .map((e) => Map<String, dynamic>.from(e))
                      .toList();
                  final folders = (_hostDrives['monitored_folders'] as List? ?? [])
                      .whereType<Map>()
                      .map((e) => Map<String, dynamic>.from(e))
                      .toList();
                  return Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Mounted Partitions (${parts.length}) — tap a drive to prefill folder path',
                        style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
                      ),
                      const SizedBox(height: 6),
                      if (parts.isEmpty)
                        Text('No disk partitions reported.', style: TextStyle(fontSize: 11, color: SentinelColors.textMuted))
                      else
                        Wrap(
                          spacing: 8,
                          runSpacing: 6,
                          children: [
                            for (final p in parts)
                              ActionChip(
                                avatar: Icon(Icons.storage_rounded, size: 15, color: SentinelColors.cyan),
                                label: Text(
                                  '${p['device']} (${p['free_gb']}/${p['total_gb']} GB • ${p['drive_type']})',
                                  style: const TextStyle(fontSize: 11),
                                ),
                                onPressed: () {
                                  final m = (p['mountpoint'] ?? p['device'] ?? '').toString().replaceAll(RegExp(r'[\\/]+$'), '');
                                  final sep = m.contains('/') ? '/' : '\\';
                                  setState(() {
                                    _driveFolderCtrl.text = '$m${sep}SentinelDLP_Protected';
                                  });
                                },
                              ),
                          ],
                        ),
                      const SizedBox(height: 10),
                      Text(
                        'Plugged USB / MTP PnP Hardware (${usbHw.length})',
                        style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
                      ),
                      const SizedBox(height: 6),
                      if (usbHw.isEmpty)
                        Text(
                          'No external MTP phone or USB hardware currently attached.',
                          style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
                        )
                      else
                        Wrap(
                          spacing: 8,
                          runSpacing: 6,
                          children: [
                            for (final u in usbHw)
                              _PillBadge(
                                '${u['name']} (${u['transport'] ?? 'USB'})',
                                SentinelColors.safe,
                              ),
                          ],
                        ),
                      const SizedBox(height: 12),
                      Text(
                        'Monitored Confidential Folders (${folders.length})',
                        style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
                      ),
                      const SizedBox(height: 6),
                      Row(
                        children: [
                          Expanded(
                            child: TextField(
                              controller: _driveFolderCtrl,
                              decoration: const InputDecoration(
                                hintText: r'e.g. D:\Sensitive_Finance',
                                isDense: true,
                                border: OutlineInputBorder(),
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          FilledButton(
                            onPressed: _driveFolderBusy ? null : _addDriveFolder,
                            child: const Text('+ Add'),
                          ),
                        ],
                      ),
                      const SizedBox(height: 8),
                      for (final f in folders)
                        Padding(
                          padding: const EdgeInsets.only(bottom: 4),
                          child: Row(
                            children: [
                              Expanded(
                                child: Text(
                                  '${f['path']} (${f['is_custom'] == true ? 'CUSTOM' : 'BASELINE'})',
                                  style: const TextStyle(fontSize: 11, fontFamily: 'monospace'),
                                ),
                              ),
                              if (f['is_custom'] == true)
                                IconButton(
                                  tooltip: 'Remove folder',
                                  onPressed: _driveFolderBusy
                                      ? null
                                      : () => _removeDriveFolder((f['path'] ?? '').toString()),
                                  icon: Icon(Icons.delete_outline, size: 18, color: SentinelColors.high),
                                ),
                            ],
                          ),
                        ),
                    ],
                  );
                }(),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        const Text(
          'Authorized Devices & Protected Assets',
          style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
        ),
        if (devices.isNotEmpty) ...[
          const SizedBox(height: 8),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(10),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  CheckboxListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    value: devices.isNotEmpty && devices.every((d) => _selectedDeviceIds.contains(d.deviceId)),
                    title: Text(
                      'Select All Devices (${_selectedDeviceIds.length}/${devices.length})',
                      style: const TextStyle(fontSize: 13, fontWeight: FontWeight.bold),
                    ),
                    onChanged: (v) => setState(() {
                      for (final d in devices) {
                        if (v == true) { _selectedDeviceIds.add(d.deviceId); }
                        else { _selectedDeviceIds.remove(d.deviceId); }
                      }
                    }),
                  ),
                  if (_selectedDeviceIds.isNotEmpty)
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        FilledButton(
                          onPressed: () async {
                            for (final d in devices.where((x) => _selectedDeviceIds.contains(x.deviceId))) {
                              await _sendSignedDeviceCommand(d, 'refresh_policy');
                            }
                            setState(() => _selectedDeviceIds.clear());
                          },
                          child: const Text('Refresh Policy Selected'),
                        ),
                        FilledButton(
                          style: FilledButton.styleFrom(backgroundColor: SentinelColors.high),
                          onPressed: () async {
                            for (final d in devices.where((x) => _selectedDeviceIds.contains(x.deviceId))) {
                              await _sendSignedDeviceCommand(d, 'block_usb', block: true);
                            }
                            setState(() => _selectedDeviceIds.clear());
                          },
                          child: const Text('Block USB Selected'),
                        ),
                        OutlinedButton(
                          onPressed: () async {
                            for (final d in devices.where((x) => _selectedDeviceIds.contains(x.deviceId))) {
                              await _sendSignedDeviceCommand(d, 'block_usb', block: false);
                            }
                            setState(() => _selectedDeviceIds.clear());
                          },
                          child: const Text('Allow USB Selected'),
                        ),
                      ],
                    ),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 10),
        if (devices.isEmpty)
          const Card(
            child: Padding(
              padding: EdgeInsets.all(20),
              child: Text('No endpoint devices have enrolled yet.'),
            ),
          )
        else
          for (final dev in devices)
            Card(
              margin: const EdgeInsets.only(bottom: 12),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(14),
                side: BorderSide(
                  color: _selectedDeviceIds.contains(dev.deviceId) ? SentinelColors.primary : SentinelColors.border,
                  width: _selectedDeviceIds.contains(dev.deviceId) ? 2 : 1,
                ),
              ),
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(
                          Icons.computer_rounded,
                          color: dev.status == 'authorized'
                              ? SentinelColors.safe
                              : SentinelColors.critical,
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Checkbox(
                                    value: _selectedDeviceIds.contains(dev.deviceId),
                                    onChanged: (v) => setState(() {
                                      if (v == true) { _selectedDeviceIds.add(dev.deviceId); }
                                      else { _selectedDeviceIds.remove(dev.deviceId); }
                                    }),
                                  ),
                                  Expanded(
                                    child: Text(
                                      dev.deviceName ?? dev.deviceId,
                                      style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                                    ),
                                  ),
                                  if (dev.deviceBrand.isNotEmpty)
                                    _PillBadge(dev.deviceBrand.toUpperCase(), SentinelColors.cyan),
                                ],
                              ),
                              if (dev.deviceModel.isNotEmpty || dev.deviceCategory.isNotEmpty || dev.browserAgent.isNotEmpty)
                                Text(
                                  [
                                    if (dev.deviceBrand.isNotEmpty) 'Brand: ${dev.deviceBrand}',
                                    if (dev.deviceCategory.isNotEmpty) dev.deviceCategory,
                                    if (dev.deviceModel.isNotEmpty) dev.deviceModel,
                                    if (dev.browserAgent.isNotEmpty) dev.browserAgent,
                                    if (dev.screenInfo.isNotEmpty) dev.screenInfo,
                                  ].join(' • '),
                                  style: TextStyle(fontSize: 11, color: SentinelColors.textPrimary),
                                ),
                              Text(
                                'Owner: ${dev.username} • ${dev.osPlatform} • Events: ${dev.eventCount} • USB: ${dev.usbEvents}',
                                style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                              ),
                              if (dev.connectedServer.isNotEmpty || dev.clientIp.isNotEmpty)
                                Text(
                                  'Server: ${dev.connectedServer.isNotEmpty ? dev.connectedServer : widget.apiClient.baseUrl} • IP: ${dev.clientIp.isNotEmpty ? dev.clientIp : "Local"}',
                                  style: TextStyle(fontSize: 11, color: SentinelColors.cyan),
                                ),
                            ],
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        _PillBadge(
                          'TRUST ${dev.trustScore}/100',
                          SentinelColors.forScore(100 - dev.trustScore),
                        ),
                        if (dev.deviceFingerprint.isNotEmpty)
                          _PillBadge('FP:${dev.deviceFingerprint}', SentinelColors.cyan),
                        if (dev.wsConnected)
                          const _PillBadge('WSS LIVE', SentinelColors.safe),
                        if (dev.cityLocation.isNotEmpty)
                          _PillBadge(dev.cityLocation, SentinelColors.cyan),
                        if (dev.credentialPrefix.isNotEmpty)
                          _PillBadge('KEY:${dev.credentialPrefix}', SentinelColors.textMuted),
                        _PillBadge(
                          dev.isSecure ? 'SECURE (${dev.criticalAlertCount} crit)' : dev.securityStatus,
                          dev.isSecure ? SentinelColors.safe : SentinelColors.critical,
                        ),
                        _PillBadge(
                          dev.status.toUpperCase(),
                          dev.status == 'authorized' ? SentinelColors.safe : SentinelColors.critical,
                        ),
                        FilledButton.icon(
                          onPressed: () => _openDeviceInspector(dev),
                          icon: const Icon(Icons.folder_open_rounded, size: 16),
                          label: const Text('Inspect Files & Apps'),
                        ),
                        OutlinedButton(
                          onPressed: () => _promptRenameDevice(dev),
                          child: const Text('Rename'),
                        ),
                        OutlinedButton(
                          onPressed: () => _toggleDeviceAuthorization(dev),
                          child: Text(dev.status == 'authorized' ? 'Revoke' : 'Authorize'),
                        ),
                        IconButton(
                          tooltip: 'Remove Device',
                          icon: const Icon(Icons.delete_outline, color: SentinelColors.critical),
                          onPressed: () => _deleteDevice(dev),
                        ),
                      ],
                    ),
                    if (_isDesktopEndpoint(dev) && dev.status == 'authorized') ...[
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        children: [
                          OutlinedButton(
                            onPressed: () => _sendSignedDeviceCommand(dev, 'refresh_policy'),
                            child: const Text('Refresh Policy'),
                          ),
                          OutlinedButton(
                            onPressed: () => _sendSignedDeviceCommand(dev, 'block_usb', block: true),
                            child: const Text('Block USB'),
                          ),
                          OutlinedButton(
                            onPressed: () => _sendSignedDeviceCommand(dev, 'block_usb', block: false),
                            child: const Text('Allow USB'),
                          ),
                          OutlinedButton(
                            onPressed: () => _promptRemoteQuarantineFile(dev),
                            child: const Text('Quarantine File'),
                          ),
                          OutlinedButton(
                            onPressed: () => _sendSignedDeviceCommand(dev, 'isolate_device', isolate: true),
                            child: const Text('Isolate Host'),
                          ),
                        ],
                      ),
                    ],
                    if (dev.protectedPaths.isNotEmpty) ...[
                      const SizedBox(height: 10),
                      Text(
                        'Protected File Directories',
                        style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                      ),
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        children: [
                          for (final path in dev.protectedPaths)
                            _PillBadge(path, SentinelColors.cyan),
                        ],
                      ),
                    ],
                    if (dev.monitoredApps.isNotEmpty) ...[
                      const SizedBox(height: 10),
                      Text(
                        'Watched Transfer & Archiving Applications',
                        style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                      ),
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 8,
                        runSpacing: 6,
                        children: [
                          for (final app in dev.monitoredApps)
                            _PillBadge(app, SentinelColors.purple),
                        ],
                      ),
                    ],
                  ],
                ),
              ),
            ),
        const SizedBox(height: 16),
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            const Expanded(
              child: Text(
                'Protected Files & Application Activity',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
              ),
            ),
            const SizedBox(width: 8),
            OutlinedButton.icon(
              onPressed: () => _cleanupHistory('events'),
              icon: const Icon(Icons.cleaning_services_outlined, size: 16),
              label: const Text('Clear Activity'),
            ),
          ],
        ),
        const SizedBox(height: 8),
        if (_events.isEmpty)
          const Card(
            child: Padding(
              padding: EdgeInsets.all(20),
              child: Text('No file or application events recorded yet.'),
            ),
          )
        else
          for (final ev in _events.take(15))
            Card(
              margin: const EdgeInsets.only(bottom: 8),
              child: ListTile(
                leading: Icon(
                  ev.sourceChannel == 'application'
                      ? Icons.apps_rounded
                      : (ev.sourceChannel.startsWith('usb')
                          ? Icons.usb_rounded
                          : Icons.folder_shared_outlined),
                  color: ev.sourceChannel == 'application'
                      ? SentinelColors.purple
                      : SentinelColors.primary,
                ),
                title: Text(ev.fileName ?? ev.eventType),
                subtitle: Text(
                  '${ev.eventType} • ${ev.sourceChannel}${ev.driveLetter != null ? ' (${ev.driveLetter})' : ''}\n'
                  '${ev.redactedExcerpt ?? ev.filePath ?? ''}',
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
      ],
    );
  }

  Widget _buildSettingsTab() {
    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Theme Mode & Color Switcher', style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  value: !widget.isDarkTheme,
                  onChanged: (isLight) => widget.onThemeChanged?.call(!isLight, widget.themeAccent),
                  title: const Text('Light Mode Default (Off = Dark SOC)', style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600)),
                ),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    for (final acc in const [('emerald', 'Emerald'), ('blue', 'Ocean Blue'), ('indigo', 'Indigo'), ('teal', 'Cyber Teal')])
                      ChoiceChip(
                        label: Text(acc.$2),
                        selected: widget.themeAccent == acc.$1,
                        onSelected: (_) => widget.onThemeChanged?.call(widget.isDarkTheme, acc.$1),
                      ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Device Permissions & Bluetooth Outage Relay', style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    _PillBadge('Location: ${_permStatus['location'] == true ? "GRANTED" : "PROMPT"}', _permStatus['location'] == true ? SentinelColors.safe : SentinelColors.medium),
                    _PillBadge('Storage: ${_permStatus['storage'] == true ? "GRANTED" : "PROMPT"}', _permStatus['storage'] == true ? SentinelColors.safe : SentinelColors.medium),
                    _PillBadge('Notifications: ${_permStatus['notifications'] == true ? "GRANTED" : "PROMPT"}', _permStatus['notifications'] == true ? SentinelColors.safe : SentinelColors.medium),
                    _PillBadge('Bluetooth: ${_btStatus['enabled'] == true ? "READY" : (_permStatus['bluetooth'] == true ? "GRANTED" : "APK ONLY")}', _btStatus['enabled'] == true ? SentinelColors.safe : SentinelColors.cyan),
                  ],
                ),
                if (_btRelayMsg.isNotEmpty) ...[
                  const SizedBox(height: 8),
                  Text(_btRelayMsg, style: TextStyle(fontSize: 12, color: SentinelColors.cyan)),
                ],
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      onPressed: () async {
                        final res = await _bridge.requestRequiredPermissions();
                        await _loadPlatformCapabilities();
                        if (!mounted) return;
                        setState(() => _btRelayMsg = (res['note'] ?? 'Permissions check updated.').toString());
                      },
                      icon: const Icon(Icons.verified_user_outlined, size: 16),
                      label: const Text('Grant Required Permissions'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () async {
                        final bt = await _bridge.getBluetoothStatus();
                        final bonded = (bt['bonded_devices'] as List?) ?? [];
                        if (bonded.isEmpty) {
                          if (mounted) {
                            setState(() => _btRelayMsg = bt['mode'] == 'browser_unavailable'
                                ? 'Bluetooth SPP offline relay requires native Android APK (Chrome blocks direct RFCOMM).'
                                : 'No paired host Bluetooth adapter found. Pair Windows/Linux PC in OS Bluetooth settings.');
                          }
                          return;
                        }
                        final firstAddr = (bonded.first as Map)['address'].toString();
                        final sendRes = await _bridge.sendBluetoothFallback(
                          address: firstAddr,
                          payloadJson: '{"device_id":"${_thisDevice?.deviceId ?? "MOBILE"}","event":"heartbeat_relay"}',
                        );
                        if (mounted) setState(() => _btRelayMsg = (sendRes['message'] ?? sendRes['status'] ?? 'Bluetooth relay attempted').toString());
                      },
                      icon: const Icon(Icons.bluetooth_connected_rounded, size: 16),
                      label: const Text('Test Bluetooth Relay'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('All Host Operations & Navigation', style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold)),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    OutlinedButton.icon(
                      onPressed: () => setState(() => _section = _NavSection.dashboard),
                      icon: const Icon(Icons.home_rounded, size: 17),
                      label: const Text('Executive Overview'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () => setState(() => _section = _NavSection.analytics),
                      icon: const Icon(Icons.analytics_outlined, size: 17),
                      label: const Text('7-Day Analytics'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () => setState(() => _section = _NavSection.vault),
                      icon: const Icon(Icons.enhanced_encryption_rounded, size: 17),
                      label: const Text('Data Vault & Zero-Trust'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () => setState(() => _section = _NavSection.workflows),
                      icon: const Icon(Icons.hub_outlined, size: 17),
                      label: const Text('Workflows & Threat Intel'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () => setState(() => _section = _NavSection.graph),
                      icon: const Icon(Icons.account_tree_outlined, size: 17),
                      label: const Text('Threat Attack Graph'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () => setState(() => _section = _NavSection.devices),
                      icon: const Icon(Icons.devices_outlined, size: 17),
                      label: const Text('Devices & QR Pairing'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _openWebsite,
                      icon: Icon(Icons.public_rounded, size: 17, color: SentinelColors.cyan),
                      label: const Text('Product Website (/site)'),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Session & Runtime Policy', style: TextStyle(fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                Text('Analyst: ${widget.username}'),
                Text('Backend API: ${widget.apiClient.baseUrl}'),
                Text('Notification Mode: ${_wsConnected ? 'Live WebSocket Push (/ws/telemetry)' : (widget.fcmReady ? 'Live Firebase FCM' : '10-sec Live Polling')}'),
                if (_browserExtStatus.isNotEmpty) ...[
                  const SizedBox(height: 4),
                  Text(
                    'Chrome/Edge Extension: ${(_browserExtStatus['status'] ?? 'not_connected').toString().toUpperCase()} '
                    '(${_browserExtStatus['online_count'] ?? 0} online • Scanned ${_browserExtStatus['total_scanned_uploads'] ?? 0} / Blocked ${_browserExtStatus['total_blocked_uploads'] ?? 0})',
                    style: TextStyle(fontSize: 12, color: SentinelColors.cyan),
                  ),
                ],
                if (_tlsStatus.isNotEmpty) ...[
                  const SizedBox(height: 4),
                  Text(
                    'Local TLS Cert: ${_tlsStatus['cert_ready'] == true ? 'SAN Ready (${((_tlsStatus['san_ips'] as List?) ?? []).join(', ')})' : 'Not Generated'}',
                    style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                  ),
                ],
                if (_policy != null) ...[
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      _PillBadge('API Key: ${_policy!.apiKeyConfigured ? "OK" : "Missing"}', _policy!.apiKeyConfigured ? SentinelColors.safe : SentinelColors.critical),
                      _PillBadge('JWT (${_policy!.jwtExpireMinutes}m)', _policy!.jwtConfigured ? SentinelColors.safe : SentinelColors.critical),
                      _PillBadge('AI: ${_policy!.geminiConfigured ? "Gemini (${_policy!.geminiModel})" : "Local Fallback"}', _policy!.geminiConfigured ? SentinelColors.safe : SentinelColors.cyan),
                    ],
                  ),
                ],
                const SizedBox(height: 12),
                if (_auditVerifyMsg != null) ...[
                  Text(
                    _auditVerifyMsg!,
                    style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: SentinelColors.safe),
                  ),
                  const SizedBox(height: 8),
                ],
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    ElevatedButton.icon(
                      onPressed: () => _cleanupHistory('all'),
                      icon: const Icon(Icons.delete_sweep_outlined, size: 18),
                      label: const Text('Clean All History At Once'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () async {
                        final msg = await widget.apiClient.verifyAuditChain();
                        if (mounted) setState(() => _auditVerifyMsg = msg);
                      },
                      icon: const Icon(Icons.verified_outlined, size: 18),
                      label: const Text('Verify Audit Chain'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () async {
                        await widget.apiClient.revokeAllSessions();
                        await widget.onLogout();
                      },
                      icon: const Icon(Icons.gpp_bad_outlined, size: 18),
                      label: const Text('Revoke All Sessions'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () async {
                        final data = await widget.apiClient.setupMfa();
                        if (!mounted) return;
                        setState(() => _mfaSecretPreview = data['secret']?.toString());
                      },
                      icon: const Icon(Icons.phonelink_lock_outlined, size: 18),
                      label: const Text('Setup TOTP MFA'),
                    ),
                    OutlinedButton.icon(
                      onPressed: widget.onLogout,
                      icon: const Icon(Icons.logout),
                      label: const Text('Sign Out'),
                    ),
                  ],
                ),
                if (_mfaSecretPreview != null) ...[
                  const SizedBox(height: 10),
                  SelectableText(
                    'TOTP Secret: $_mfaSecretPreview',
                    style: TextStyle(fontSize: 12, color: SentinelColors.cyan),
                  ),
                  const SizedBox(height: 6),
                  Row(
                    children: [
                      Expanded(
                        child: TextField(
                          controller: _mfaCodeCtrl,
                          decoration: const InputDecoration(hintText: '6-digit TOTP', isDense: true, border: OutlineInputBorder()),
                        ),
                      ),
                      const SizedBox(width: 8),
                      ElevatedButton(
                        onPressed: () async {
                          final msg = await widget.apiClient.enableMfa(_mfaCodeCtrl.text.trim());
                          if (!mounted) return;
                          setState(() => _auditVerifyMsg = msg);
                        },
                        child: const Text('Enable MFA'),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Team Users (${_users.length}) & Account Security', style: const TextStyle(fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                for (final u in _users.take(8))
                  Text('• ${u.username} (${u.role})', style: const TextStyle(fontSize: 12)),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _newUserController,
                        decoration: const InputDecoration(hintText: 'New username', isDense: true, border: OutlineInputBorder()),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: TextField(
                        controller: _newUserPassController,
                        obscureText: true,
                        decoration: const InputDecoration(hintText: 'Password', isDense: true, border: OutlineInputBorder()),
                      ),
                    ),
                    const SizedBox(width: 8),
                    ElevatedButton(onPressed: _createTeamUser, child: const Text('+ User')),
                  ],
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _currPassController,
                        obscureText: true,
                        decoration: const InputDecoration(hintText: 'Current pass', isDense: true, border: OutlineInputBorder()),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: TextField(
                        controller: _nextPassController,
                        obscureText: true,
                        decoration: const InputDecoration(hintText: 'New pass', isDense: true, border: OutlineInputBorder()),
                      ),
                    ),
                    const SizedBox(width: 8),
                    OutlinedButton(onPressed: _changePassword, child: const Text('Update')),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Quick Sample Scan & Feature Cleanup', style: TextStyle(fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    OutlinedButton(
                      onPressed: () => _runSampleThreatScan(
                        'eicar_mobile_test.txt',
                        'X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*',
                      ),
                      child: const Text('Run Sample EICAR'),
                    ),
                    OutlinedButton(onPressed: () => _cleanupHistory('alerts'), child: const Text('Clear Alerts')),
                    OutlinedButton(onPressed: () => _cleanupHistory('events'), child: const Text('Clear Events')),
                    OutlinedButton(onPressed: () => _cleanupHistory('file_scans'), child: Text('Clear Scans (${_scanHistory.length})')),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Expanded(
              child: Text(
                'Immutable Audit Trail (${_auditLogs.length})',
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
              ),
            ),
            const SizedBox(width: 8),
            OutlinedButton.icon(
              onPressed: () => _cleanupHistory('audit_logs'),
              icon: const Icon(Icons.cleaning_services_outlined, size: 16),
              label: const Text('Clear Audit'),
            ),
          ],
        ),
        const SizedBox(height: 8),
        for (final log in _auditLogs)
          Card(
            margin: const EdgeInsets.only(bottom: 8),
            child: ListTile(
              leading: Icon(Icons.history_edu_outlined, color: SentinelColors.cyan),
              title: Text('${log.action} • ${log.targetType} #${log.targetId}'),
              subtitle: Text('Actor: ${log.actor} • ${_shortTime(log.createdAt)}'),
            ),
          ),
      ],
    );
  }
}

class _SentinelKpiCard extends StatelessWidget {
  final String title;
  final String value;
  final String badge;
  final IconData icon;
  final Color accent;

  const _SentinelKpiCard({
    required this.title,
    required this.value,
    required this.badge,
    required this.icon,
    required this.accent,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: SentinelColors.surface,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: accent.withValues(alpha: 0.45)),
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            accent.withValues(alpha: 0.14),
            SentinelColors.surface,
          ],
        ),
        boxShadow: [
          BoxShadow(
            color: accent.withValues(alpha: 0.12),
            blurRadius: 16,
            offset: const Offset(0, 4),
          ),
        ],
      ),
      child: Row(
        children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: accent.withValues(alpha: 0.18),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: accent.withValues(alpha: 0.32)),
            ),
            child: Icon(icon, color: accent, size: 24),
          ),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(title, style: TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
                const SizedBox(height: 2),
                Text(value, style: const TextStyle(fontSize: 22, fontWeight: FontWeight.bold)),
                Text(badge, style: TextStyle(fontSize: 11, color: accent)),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _LegendDot extends StatelessWidget {
  final String label;
  final Color color;

  const _LegendDot(this.label, this.color);

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          width: 10,
          height: 10,
          decoration: BoxDecoration(color: color, shape: BoxShape.circle),
        ),
        const SizedBox(width: 6),
        Text(label, style: TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
      ],
    );
  }
}

class _PillBadge extends StatelessWidget {
  final String label;
  final Color color;

  const _PillBadge(this.label, this.color);

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.2),
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: color.withValues(alpha: 0.55)),
      ),
      child: Text(
        label,
        style: TextStyle(color: color, fontSize: 11, fontWeight: FontWeight.w600),
      ),
    );
  }
}

class _MobileRiskBar extends StatelessWidget {
  final String label;
  final double value;
  final Color color;

  const _MobileRiskBar(this.label, this.value, this.color);

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        SizedBox(
          width: 126,
          child: Text(label, style: TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
        ),
        Expanded(
          child: ClipRRect(
            borderRadius: BorderRadius.circular(4),
            child: LinearProgressIndicator(
              value: (value.clamp(0, 100)) / 100.0,
              minHeight: 7,
              backgroundColor: SentinelColors.surfaceAlt,
              valueColor: AlwaysStoppedAnimation<Color>(color),
            ),
          ),
        ),
        const SizedBox(width: 8),
        SizedBox(
          width: 36,
          child: Text(
            '${value.round()}%',
            textAlign: TextAlign.right,
            style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
          ),
        ),
      ],
    );
  }
}

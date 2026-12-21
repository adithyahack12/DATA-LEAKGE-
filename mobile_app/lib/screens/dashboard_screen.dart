import 'dart:async';
import 'dart:convert';
import 'package:file_picker/file_picker.dart';
import 'package:material_ui/material_ui.dart';

import '../models/dlp_models.dart';
import '../services/api_client.dart';
import '../theme/sentinel_theme.dart';
import '../widgets/alert_detail_modal.dart';
import '../widgets/risk_gauge.dart';
import '../widgets/risk_trend_chart.dart';
import 'alert_detail_screen.dart';

enum _NavSection { dashboard, alerts, security, copilot, analytics, devices, settings }

class _CopilotChatItem {
  final bool isUser;
  final String text;
  final List<String> highlights;
  final List<String> actions;
  final String provider;
  final String? model;

  const _CopilotChatItem({
    required this.isUser,
    required this.text,
    this.highlights = const [],
    this.actions = const [],
    this.provider = 'local_grounded',
    this.model,
  });
}

class DashboardScreen extends StatefulWidget {
  final DlpApiClient apiClient;
  final String username;
  final bool fcmReady;
  final Future<void> Function() onLogout;

  const DashboardScreen({
    super.key,
    required this.apiClient,
    required this.username,
    required this.fcmReady,
    required this.onLogout,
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
  List<QuarantineVaultItem> _vaultItems = [];
  FileScanReport? _latestScan;
  LinkScanReport? _latestLink;
  SystemScanReport? _latestSystemScan;
  CleanAndSecureReport? _latestClean;
  final List<_CopilotChatItem> _copilotHistory = [];
  final TextEditingController _linkController = TextEditingController();
  final TextEditingController _copilotController = TextEditingController();
  bool _scanningLink = false;
  bool _scanningFile = false;
  bool _scanningSystem = false;
  bool _cleaningSystem = false;
  bool _copilotBusy = false;
  String? _selectedSeverity;
  bool _loading = true;
  String? _error;
  DateTime? _lastUpdated;
  Timer? _pollTimer;

  @override
  void initState() {
    super.initState();
    _loadData();
    _pollTimer = Timer.periodic(const Duration(seconds: 10), (_) => _loadData(silent: true));
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _linkController.dispose();
    _copilotController.dispose();
    super.dispose();
  }

  Future<void> _loadData({bool silent = false}) async {
    if (!silent && mounted) {
      setState(() {
        _loading = true;
        _error = null;
      });
    }
    try {
      final results = await Future.wait([
        widget.apiClient.fetchDashboardAnalytics(),
        widget.apiClient.fetchAlerts(severity: _selectedSeverity),
        widget.apiClient.fetchEvents(limit: 40),
        widget.apiClient.fetchAuditLogs(limit: 40),
        widget.apiClient.fetchScanHistory(limit: 20).catchError((_) => <FileScanReport>[]),
        widget.apiClient.fetchLinkHistory(limit: 15).catchError((_) => <LinkScanReport>[]),
        widget.apiClient.fetchQuarantineVault().catchError((_) => <QuarantineVaultItem>[]),
      ]);
      if (!mounted) return;
      setState(() {
        _analytics = results[0] as DashboardAnalytics;
        _alerts = results[1] as List<AlertItem>;
        _events = results[2] as List<EndpointEventItem>;
        _auditLogs = results[3] as List<AuditLogItem>;
        _scanHistory = results[4] as List<FileScanReport>;
        _linkHistory = results[5] as List<LinkScanReport>;
        _vaultItems = results[6] as List<QuarantineVaultItem>;
        _lastUpdated = DateTime.now();
        _loading = false;
        _error = null;
      });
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
      final report = await widget.apiClient.scanFileBytes(
        fileName: fileName,
        bytes: utf8.encode(payload),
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
      final picked = await FilePicker.pickFiles(withData: true);
      if (picked == null || picked.files.isEmpty) return;
      final file = picked.files.first;
      final bytes = file.bytes;
      if (bytes == null || bytes.isEmpty) {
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
      final report = await widget.apiClient.scanFileBytes(
        fileName: file.name,
        bytes: bytes,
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
      final report = await widget.apiClient.scanLink(url);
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
    if (_scanningSystem) return;
    setState(() => _scanningSystem = true);
    try {
      final res = await widget.apiClient.runSystemScan();
      if (!mounted) return;
      setState(() => _latestSystemScan = res);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(res.summary.isNotEmpty ? res.summary : 'System sweep: ${res.verdict.toUpperCase()}')),
      );
      await _loadData(silent: true);
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('System scan failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _scanningSystem = false);
    }
  }

  Future<void> _runCleanAndSecure() async {
    if (_cleaningSystem) return;
    setState(() => _cleaningSystem = true);
    try {
      final res = await widget.apiClient.cleanAndSecureSystem();
      if (!mounted) return;
      setState(() => _latestClean = res);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(res.statusMessage)),
      );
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

  Future<void> _askCopilot(String question) async {
    final trimmed = question.trim();
    if (trimmed.isEmpty || _copilotBusy) return;
    setState(() {
      _copilotBusy = true;
      _copilotHistory.add(_CopilotChatItem(isUser: true, text: trimmed));
      _copilotController.clear();
    });
    try {
      final res = await widget.apiClient.askCopilot(trimmed);
      if (!mounted) return;
      setState(() {
        _copilotHistory.add(
          _CopilotChatItem(
            isUser: false,
            text: res.answer,
            highlights: res.highlights,
            actions: res.recommendedActions,
            provider: res.provider,
            model: res.model,
          ),
        );
      });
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
      (_NavSection.copilot, Icons.auto_awesome_rounded, 'AI Copilot'),
      (_NavSection.analytics, Icons.analytics_outlined, 'Analytics'),
      (_NavSection.devices, Icons.devices_outlined, 'Devices'),
      (_NavSection.settings, Icons.settings_outlined, 'Settings'),
    ];

    return Container(
      width: 224,
      decoration: const BoxDecoration(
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
                  padding: const EdgeInsets.all(8),
                  decoration: BoxDecoration(
                    color: SentinelColors.primary.withValues(alpha: 0.2),
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: const Icon(Icons.verified_user, color: SentinelColors.cyan, size: 24),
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
                        style: TextStyle(fontSize: 10, color: SentinelColors.textMuted),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const Divider(height: 1),
          const SizedBox(height: 10),
          for (final item in navItems)
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
              child: Material(
                color: _section == item.$1
                    ? SentinelColors.primary
                    : Colors.transparent,
                borderRadius: BorderRadius.circular(8),
                child: InkWell(
                  borderRadius: BorderRadius.circular(8),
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
          const Spacer(),
          const Divider(height: 1),
          Padding(
            padding: const EdgeInsets.all(10),
            child: InkWell(
              borderRadius: BorderRadius.circular(8),
              onTap: widget.onLogout,
              child: const Padding(
                padding: EdgeInsets.symmetric(horizontal: 12, vertical: 11),
                child: Row(
                  children: [
                    Icon(Icons.logout_rounded, size: 19, color: SentinelColors.textMuted),
                    SizedBox(width: 12),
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

  Widget _buildDesktopTopBar() {
    return Container(
      height: 58,
      padding: const EdgeInsets.symmetric(horizontal: 22),
      decoration: const BoxDecoration(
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
          IconButton(
            tooltip: 'Refresh',
            onPressed: () => _loadData(),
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
                const Icon(Icons.person_outline, size: 16, color: SentinelColors.cyan),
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
      decoration: const BoxDecoration(
        border: Border(top: BorderSide(color: SentinelColors.border)),
      ),
      child: Row(
        children: [
          const Icon(Icons.check_circle, size: 14, color: SentinelColors.safe),
          const SizedBox(width: 6),
          Text(
            'All systems operational • Last updated: $ts • ${widget.fcmReady ? 'FCM Live' : 'Live Polling (10s)'}',
            style: const TextStyle(fontSize: 12, color: SentinelColors.textMuted),
          ),
        ],
      ),
    );
  }

  Widget _buildDesktopBody() {
    switch (_section) {
      case _NavSection.dashboard:
        return _buildDesktopDashboardTab();
      case _NavSection.alerts:
        return _buildAlertsTab(isDesktop: true);
      case _NavSection.security:
        return _buildSecurityTab();
      case _NavSection.copilot:
        return _buildCopilotTab();
      case _NavSection.analytics:
        return _buildAnalyticsTab();
      case _NavSection.devices:
        return _buildDevicesTab();
      case _NavSection.settings:
        return _buildSettingsTab();
    }
  }

  Widget _buildDesktopDashboardTab() {
    final a = _analytics;
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        // 4 Colored KPI Cards
        Row(
          children: [
            Expanded(
              child: _SentinelKpiCard(
                title: 'Total Events',
                value: '${a?.totalEvents ?? 0}',
                badge: 'USB: ${a?.usbEvents ?? 0}',
                icon: Icons.description_outlined,
                accent: SentinelColors.primary,
              ),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: _SentinelKpiCard(
                title: 'Open Alerts',
                value: '${a?.openAlerts ?? 0}',
                badge: 'Total: ${a?.totalAlerts ?? 0}',
                icon: Icons.warning_amber_rounded,
                accent: SentinelColors.critical,
              ),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: _SentinelKpiCard(
                title: 'Quarantined',
                value: '${a?.simulatedBlockedCount ?? 0}',
                badge: 'Policy isolated',
                icon: Icons.verified_user_outlined,
                accent: SentinelColors.safe,
              ),
            ),
            const SizedBox(width: 14),
            Expanded(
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
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              flex: 2,
              child: Card(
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
              ),
            ),
            const SizedBox(width: 16),
            Expanded(
              flex: 1,
              child: Card(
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
                        const Padding(
                          padding: EdgeInsets.symmetric(vertical: 48),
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
                                borderRadius: BorderRadius.circular(10),
                              ),
                              child: Row(
                                children: [
                                  const CircleAvatar(
                                    radius: 14,
                                    backgroundColor: SentinelColors.surfaceAlt,
                                    child: Icon(Icons.person, size: 16, color: SentinelColors.textMuted),
                                  ),
                                  const SizedBox(width: 10),
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        Text(
                                          u.username,
                                          style: const TextStyle(fontWeight: FontWeight.w600),
                                        ),
                                        Text(
                                          '${u.alertCount} alert(s) • ${u.latestDeviceId}',
                                          style: const TextStyle(
                                            fontSize: 11,
                                            color: SentinelColors.textMuted,
                                          ),
                                        ),
                                      ],
                                    ),
                                  ),
                                  Container(
                                    padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
                                    decoration: BoxDecoration(
                                      color: SentinelColors.forScore(u.maxRiskScore),
                                      borderRadius: BorderRadius.circular(6),
                                    ),
                                    child: Text(
                                      '${u.maxRiskScore}',
                                      style: const TextStyle(
                                        color: Colors.white,
                                        fontWeight: FontWeight.bold,
                                        fontSize: 12,
                                      ),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ),
                    ],
                  ),
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 18),
        // Bottom row: Recent Alerts Table
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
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
                      child: const Text('View All →'),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                if (_alerts.isEmpty)
                  const Padding(
                    padding: EdgeInsets.symmetric(vertical: 28),
                    child: Center(
                      child: Text(
                        'No active threats detected. All authorized devices and protected files are secure.',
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
        ),
      ],
    );
  }

  // =========================================================================
  // MOBILE LAYOUT (< 900px) — Matches Right Side of Mockup
  // =========================================================================
  Widget _buildMobileScaffold() {
    return Scaffold(
      appBar: AppBar(
        backgroundColor: SentinelColors.sidebar,
        title: const Row(
          children: [
            Icon(Icons.verified_user, color: SentinelColors.cyan, size: 22),
            SizedBox(width: 8),
            Expanded(
              child: Text(
                'SentinelDLP',
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontWeight: FontWeight.bold),
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Devices',
            icon: const Icon(Icons.devices_outlined),
            onPressed: () => setState(() => _section = _NavSection.devices),
          ),
          IconButton(icon: const Icon(Icons.refresh), onPressed: () => _loadData()),
          IconButton(icon: const Icon(Icons.logout), onPressed: widget.onLogout),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: () => _loadData(),
        child: _loading && _analytics == null
            ? const Center(child: CircularProgressIndicator())
            : _buildMobileBody(),
      ),
      bottomNavigationBar: NavigationBar(
        backgroundColor: SentinelColors.sidebar,
        selectedIndex: const [
          _NavSection.dashboard,
          _NavSection.alerts,
          _NavSection.security,
          _NavSection.copilot,
          _NavSection.settings,
        ].indexOf(_section).clamp(0, 4),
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
          NavigationDestination(icon: Icon(Icons.settings_outlined), label: 'Settings'),
        ],
      ),
    );
  }

  Widget _buildMobileBody() {
    switch (_section) {
      case _NavSection.dashboard:
        return _buildMobileHomeTab();
      case _NavSection.alerts:
        return _buildAlertsTab(isDesktop: false);
      case _NavSection.security:
        return _buildSecurityTab();
      case _NavSection.copilot:
        return _buildCopilotTab();
      case _NavSection.analytics:
        return _buildAnalyticsTab();
      case _NavSection.devices:
        return _buildDevicesTab();
      case _NavSection.settings:
        return _buildSettingsTab();
    }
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
          const Card(
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Column(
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

  Widget _buildSecurityTab() {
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
                  'System & Endpoint Threat Prevention',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                const Text(
                  'Scan protected files, processes, and startup items on your endpoint, then isolate malware into Quarantine Vault.',
                  style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                ),
                const SizedBox(height: 12),
                if (_scanningSystem || _cleaningSystem) ...[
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
                      label: Text(_scanningSystem ? 'Scanning...' : 'Full System Scan'),
                    ),
                    OutlinedButton.icon(
                      onPressed: _cleaningSystem ? null : _runCleanAndSecure,
                      icon: const Icon(Icons.cleaning_services_rounded, size: 18),
                      label: Text(_cleaningSystem ? 'Cleaning...' : 'Clean & Safe'),
                    ),
                  ],
                ),
                if (_latestSystemScan != null) ...[
                  const SizedBox(height: 12),
                  _PillBadge(
                    'Sweep: ${_latestSystemScan!.verdict.toUpperCase()} (${_latestSystemScan!.overallRiskScore}/100)',
                    SentinelColors.forSeverity(_latestSystemScan!.verdict == 'malicious' ? 'critical' : 'low'),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    'Files: ${_latestSystemScan!.filesScanned} • Flagged: ${_latestSystemScan!.filesFlagged} • Auto-Quarantined: ${_latestSystemScan!.filesQuarantined}',
                    style: const TextStyle(fontSize: 12),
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
                const Text(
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
                        style: const TextStyle(fontSize: 11, color: SentinelColors.textMuted),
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
                  const Text(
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

  Widget _buildCopilotTab() {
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
                const Text(
                  'Powered by Google Gemini (with automatic local grounded telemetry fallback).',
                  style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    OutlinedButton(
                      onPressed: () => _askCopilot('Summarize current security posture'),
                      child: const Text('Summarize posture'),
                    ),
                    OutlinedButton(
                      onPressed: () => _askCopilot('Show connected and revoked devices'),
                      child: const Text('Check devices'),
                    ),
                    OutlinedButton(
                      onPressed: () => _askCopilot('Check remediation and quarantine status'),
                      child: const Text('Quarantine status'),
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
                        Row(
                          mainAxisAlignment: MainAxisAlignment.spaceBetween,
                          children: [
                            Text(
                              msg.isUser
                                  ? 'You'
                                  : (msg.provider == 'gemini'
                                      ? 'Gemini (${msg.model ?? "hydrogen"})'
                                      : 'Local Telemetry Engine'),
                              style: TextStyle(
                                fontSize: 11,
                                fontWeight: FontWeight.bold,
                                color: msg.isUser ? SentinelColors.primary : SentinelColors.cyan,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 4),
                        Text(msg.text, style: const TextStyle(fontSize: 13)),
                        for (final h in msg.highlights)
                          Padding(
                            padding: const EdgeInsets.only(top: 4),
                            child: Text('• $h', style: const TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
                          ),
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
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _copilotController,
                        decoration: const InputDecoration(
                          hintText: 'Ask Gemini about alerts, viruses, devices...',
                          isDense: true,
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    ElevatedButton(
                      onPressed: _copilotBusy ? null : () => _askCopilot(_copilotController.text),
                      child: const Text('Ask'),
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
        const SizedBox(height: 12),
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
              child: ListTile(
                onTap: () => _openAlert(alert.id, isDesktop: isDesktop),
                leading: CircleAvatar(
                  backgroundColor: SentinelColors.forScore(alert.riskScore).withValues(alpha: 0.18),
                  child: Text(
                    '${alert.riskScore}',
                    style: TextStyle(
                      color: SentinelColors.forScore(alert.riskScore),
                      fontWeight: FontWeight.bold,
                    ),
                  ),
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
                    const Text(
                      '7-Day Risk Trend (Normal vs Risky)',
                      style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                    ),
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
                  'Severity Distribution & Response Metrics',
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
                  ],
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildDevicesTab() {
    final devices = _analytics?.devices ?? [];
    return ListView(
      padding: const EdgeInsets.all(18),
      children: [
        const Text(
          'Authorized Devices & Protected Assets',
          style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
        ),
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
                              Text(
                                dev.deviceName ?? dev.deviceId,
                                style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                              ),
                              Text(
                                'Owner: ${dev.username} • ${dev.osPlatform} • Events: ${dev.eventCount} • USB: ${dev.usbEvents}',
                                style: const TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                              ),
                            ],
                          ),
                        ),
                        _PillBadge(
                          dev.status.toUpperCase(),
                          dev.status == 'authorized' ? SentinelColors.safe : SentinelColors.critical,
                        ),
                        const SizedBox(width: 10),
                        OutlinedButton(
                          onPressed: () => _toggleDeviceAuthorization(dev),
                          child: Text(dev.status == 'authorized' ? 'Revoke' : 'Authorize'),
                        ),
                      ],
                    ),
                    if (dev.protectedPaths.isNotEmpty) ...[
                      const SizedBox(height: 10),
                      const Text(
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
                      const Text(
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
            const Text(
              'Protected Files & Application Activity',
              style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
            ),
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
                const Text('Session & System Configuration', style: TextStyle(fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                Text('Analyst: ${widget.username}'),
                Text('Backend API: ${widget.apiClient.baseUrl}'),
                Text('Notification Mode: ${widget.fcmReady ? 'Live Firebase FCM' : '10-sec Live Polling'}'),
                const SizedBox(height: 12),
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
                      onPressed: () => setState(() => _section = _NavSection.devices),
                      icon: const Icon(Icons.devices_outlined),
                      label: const Text('Connected Devices'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () => setState(() => _section = _NavSection.analytics),
                      icon: const Icon(Icons.analytics_outlined),
                      label: const Text('Risk Analytics'),
                    ),
                    OutlinedButton.icon(
                      onPressed: widget.onLogout,
                      icon: const Icon(Icons.logout),
                      label: const Text('Sign Out'),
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
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    const Text('File & Payload Threat Scanner', style: TextStyle(fontWeight: FontWeight.bold)),
                    OutlinedButton(
                      onPressed: () => _cleanupHistory('file_scans'),
                      child: Text('Clear Scans (${_scanHistory.length})'),
                    ),
                  ],
                ),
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
                      child: const Text('Run Virus Scan (EICAR)'),
                    ),
                  ],
                ),
                if (_latestScan != null) ...[
                  const SizedBox(height: 10),
                  Text(
                    'Latest: ${_latestScan!.fileName} -> ${_latestScan!.verdict.toUpperCase()} (${_latestScan!.threatScore}/100)',
                    style: const TextStyle(fontWeight: FontWeight.w600),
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
            Text(
              'Immutable Audit Trail (${_auditLogs.length})',
              style: const TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
            ),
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
              leading: const Icon(Icons.history_edu_outlined, color: SentinelColors.cyan),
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
      ),
      child: Row(
        children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: accent.withValues(alpha: 0.2),
              borderRadius: BorderRadius.circular(12),
            ),
            child: Icon(icon, color: accent, size: 24),
          ),
          const SizedBox(width: 14),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(title, style: const TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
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
        Text(label, style: const TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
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
          child: Text(label, style: const TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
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

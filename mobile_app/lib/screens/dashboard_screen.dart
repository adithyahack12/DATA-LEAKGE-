import 'dart:async';
import 'package:material_ui/material_ui.dart';

import '../models/dlp_models.dart';
import '../services/api_client.dart';
import 'alert_detail_screen.dart';
import 'audit_settings_screen.dart';
import 'events_screen.dart';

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
  DashboardStats? _stats;
  List<AlertItem> _alerts = [];
  String? _selectedSeverity;
  bool _loading = true;
  String? _error;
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
        widget.apiClient.fetchStats(),
        widget.apiClient.fetchAlerts(severity: _selectedSeverity),
      ]);
      if (!mounted) return;
      setState(() {
        _stats = results[0] as DashboardStats;
        _alerts = results[1] as List<AlertItem>;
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
          _error = 'Connection error while syncing alerts.';
        });
      }
    }
  }

  Color _severityColor(String severity) {
    switch (severity) {
      case 'critical':
        return Colors.redAccent;
      case 'high':
        return Colors.deepOrangeAccent;
      case 'medium':
        return Colors.amber;
      default:
        return Colors.tealAccent;
    }
  }

  Future<void> _openAlert(int alertId) async {
    await Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => AlertDetailScreen(
          apiClient: widget.apiClient,
          alertId: alertId,
        ),
      ),
    );
    await _loadData(silent: true);
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final stats = _stats;
    final critHighCount = (stats?.alertsBySeverity['critical'] ?? 0) +
        (stats?.alertsBySeverity['high'] ?? 0);

    return Scaffold(
      appBar: AppBar(
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('AI-DLP Threat Monitor'),
            Text(
              'Analyst: ${widget.username} • ${widget.fcmReady ? 'FCM Live' : 'Polling Mode'}',
              style: theme.textTheme.labelSmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Endpoint Telemetry Events',
            icon: const Icon(Icons.list_alt_outlined),
            onPressed: () {
              Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) => EventsScreen(apiClient: widget.apiClient),
                ),
              );
            },
          ),
          IconButton(
            tooltip: 'Audit Trail & Settings',
            icon: const Icon(Icons.admin_panel_settings_outlined),
            onPressed: () {
              Navigator.of(context).push(
                MaterialPageRoute<void>(
                  builder: (_) => AuditSettingsScreen(
                    apiClient: widget.apiClient,
                    username: widget.username,
                    fcmReady: widget.fcmReady,
                    onLogout: widget.onLogout,
                  ),
                ),
              );
            },
          ),
          IconButton(
            tooltip: 'Refresh',
            icon: const Icon(Icons.refresh),
            onPressed: () => _loadData(),
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: () => _loadData(),
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            if (_error != null)
              Container(
                margin: const EdgeInsets.only(bottom: 12),
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: theme.colorScheme.errorContainer,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Text(
                  _error!,
                  style: TextStyle(color: theme.colorScheme.onErrorContainer),
                ),
              ),
            GridView.count(
              crossAxisCount: 2,
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              mainAxisSpacing: 10,
              crossAxisSpacing: 10,
              childAspectRatio: 1.75,
              children: [
                _KpiCard(
                  label: 'Open Alerts',
                  value: (stats?.openAlerts ?? 0).toString(),
                  icon: Icons.warning_amber_rounded,
                  accent: Colors.orangeAccent,
                ),
                _KpiCard(
                  label: 'Critical / High',
                  value: critHighCount.toString(),
                  icon: Icons.gpp_maybe_outlined,
                  accent: Colors.redAccent,
                ),
                _KpiCard(
                  label: 'USB Events',
                  value: (stats?.usbEvents ?? 0).toString(),
                  icon: Icons.usb_rounded,
                  accent: Colors.cyanAccent,
                ),
                _KpiCard(
                  label: 'Total Events',
                  value: (stats?.totalEvents ?? 0).toString(),
                  icon: Icons.analytics_outlined,
                  accent: theme.colorScheme.primary,
                ),
              ],
            ),
            const SizedBox(height: 16),
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(
                children: [
                  for (final option in <String?>[null, 'critical', 'high', 'medium', 'low'])
                    Padding(
                      padding: const EdgeInsets.only(right: 8),
                      child: FilterChip(
                        label: Text(option == null ? 'All Severities' : option.toUpperCase()),
                        selected: _selectedSeverity == option,
                        onSelected: (_) {
                          setState(() => _selectedSeverity = option);
                          _loadData();
                        },
                      ),
                    ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            Text(
              'Recent Threat Alerts (${_alerts.length})',
              style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 8),
            if (_loading && _alerts.isEmpty)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 40),
                child: Center(child: CircularProgressIndicator()),
              )
            else if (_alerts.isEmpty)
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(24),
                  child: Column(
                    children: [
                      Icon(Icons.verified_user_outlined, size: 42, color: theme.colorScheme.primary),
                      const SizedBox(height: 8),
                      const Text('No alerts recorded for the selected filter.'),
                    ],
                  ),
                ),
              )
            else
              for (final alert in _alerts)
                Card(
                  margin: const EdgeInsets.only(bottom: 10),
                  child: InkWell(
                    borderRadius: BorderRadius.circular(12),
                    onTap: () => _openAlert(alert.id),
                    child: Padding(
                      padding: const EdgeInsets.all(14),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Container(
                            width: 48,
                            height: 48,
                            alignment: Alignment.center,
                            decoration: BoxDecoration(
                              color: _severityColor(alert.severity).withValues(alpha: 0.16),
                              borderRadius: BorderRadius.circular(10),
                              border: Border.all(
                                color: _severityColor(alert.severity).withValues(alpha: 0.6),
                              ),
                            ),
                            child: Text(
                              '${alert.riskScore}',
                              style: theme.textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.bold,
                                color: _severityColor(alert.severity),
                              ),
                            ),
                          ),
                          const SizedBox(width: 12),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text(
                                  alert.title,
                                  maxLines: 2,
                                  overflow: TextOverflow.ellipsis,
                                  style: theme.textTheme.titleSmall?.copyWith(
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  alert.reason,
                                  maxLines: 2,
                                  overflow: TextOverflow.ellipsis,
                                  style: theme.textTheme.bodySmall?.copyWith(
                                    color: theme.colorScheme.onSurfaceVariant,
                                  ),
                                ),
                                const SizedBox(height: 8),
                                Wrap(
                                  spacing: 8,
                                  runSpacing: 4,
                                  children: [
                                    _TagBadge(
                                      label: alert.severity.toUpperCase(),
                                      color: _severityColor(alert.severity),
                                    ),
                                    _TagBadge(
                                      label: alert.status.replaceAll('_', ' ').toUpperCase(),
                                      color: theme.colorScheme.secondary,
                                    ),
                                    _TagBadge(
                                      label: alert.deviceId,
                                      color: theme.colorScheme.outline,
                                    ),
                                  ],
                                ),
                              ],
                            ),
                          ),
                          const Icon(Icons.chevron_right),
                        ],
                      ),
                    ),
                  ),
                ),
          ],
        ),
      ),
    );
  }
}

class _KpiCard extends StatelessWidget {
  final String label;
  final String value;
  final IconData icon;
  final Color accent;

  const _KpiCard({
    required this.label,
    required this.value,
    required this.icon,
    required this.accent,
  });

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  label,
                  style: theme.textTheme.labelMedium?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
                Icon(icon, size: 18, color: accent),
              ],
            ),
            Text(
              value,
              style: theme.textTheme.headlineSmall?.copyWith(
                fontWeight: FontWeight.bold,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _TagBadge extends StatelessWidget {
  final String label;
  final Color color;

  const _TagBadge({required this.label, required this.color});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(6),
      ),
      child: Text(
        label,
        style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: color),
      ),
    );
  }
}

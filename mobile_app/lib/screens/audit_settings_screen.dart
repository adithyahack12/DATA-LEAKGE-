import 'package:material_ui/material_ui.dart';

import '../models/dlp_models.dart';
import '../services/api_client.dart';

class AuditSettingsScreen extends StatefulWidget {
  final DlpApiClient apiClient;
  final String username;
  final bool fcmReady;
  final Future<void> Function() onLogout;

  const AuditSettingsScreen({
    super.key,
    required this.apiClient,
    required this.username,
    required this.fcmReady,
    required this.onLogout,
  });

  @override
  State<AuditSettingsScreen> createState() => _AuditSettingsScreenState();
}

class _AuditSettingsScreenState extends State<AuditSettingsScreen> {
  List<AuditLogItem> _logs = [];
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _loadLogs();
  }

  Future<void> _loadLogs() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final logs = await widget.apiClient.fetchAuditLogs();
      if (!mounted) return;
      setState(() {
        _logs = logs;
        _loading = false;
      });
    } catch (err) {
      if (mounted) {
        setState(() {
          _error = err.toString();
          _loading = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Audit Trail & Settings'),
        actions: [
          IconButton(icon: const Icon(Icons.refresh), onPressed: _loadLogs),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: _loadLogs,
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text('Session & Security Status', style: theme.textTheme.titleSmall),
                    const SizedBox(height: 8),
                    Text('Signed in analyst: ${widget.username}'),
                    Text('Backend API: ${widget.apiClient.baseUrl}'),
                    Text('FCM Push Mode: ${widget.fcmReady ? 'Live Firebase' : 'Polling Fallback'}'),
                    const SizedBox(height: 12),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        OutlinedButton.icon(
                          onPressed: () async {
                            await widget.apiClient.cleanupHistory('audit_logs');
                            await _loadLogs();
                          },
                          icon: const Icon(Icons.cleaning_services_outlined),
                          label: const Text('Clear Audit History'),
                        ),
                        OutlinedButton.icon(
                          onPressed: () async {
                            await widget.apiClient.cleanupHistory('all');
                            await _loadLogs();
                          },
                          icon: const Icon(Icons.delete_sweep_outlined),
                          label: const Text('Clean All At Once'),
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
            const SizedBox(height: 16),
            Text(
              'Immutable Audit Log (${_logs.length})',
              style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 8),
            if (_error != null)
              Card(
                color: theme.colorScheme.errorContainer,
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: Text(_error!, style: TextStyle(color: theme.colorScheme.onErrorContainer)),
                ),
              )
            else if (_loading && _logs.isEmpty)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 40),
                child: Center(child: CircularProgressIndicator()),
              )
            else
              for (final log in _logs)
                Card(
                  margin: const EdgeInsets.only(bottom: 8),
                  child: ListTile(
                    leading: const Icon(Icons.history_edu_outlined),
                    title: Text('${log.action} • ${log.targetType} #${log.targetId}'),
                    subtitle: Text('Actor: ${log.actor}\n${log.createdAt}'),
                    isThreeLine: true,
                  ),
                ),
          ],
        ),
      ),
    );
  }
}

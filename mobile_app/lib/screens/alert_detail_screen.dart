import 'package:material_ui/material_ui.dart';

import '../models/dlp_models.dart';
import '../services/api_client.dart';

class AlertDetailScreen extends StatefulWidget {
  final DlpApiClient apiClient;
  final int alertId;

  const AlertDetailScreen({
    super.key,
    required this.apiClient,
    required this.alertId,
  });

  @override
  State<AlertDetailScreen> createState() => _AlertDetailScreenState();
}

class _AlertDetailScreenState extends State<AlertDetailScreen> {
  AlertDetail? _detail;
  bool _loading = true;
  bool _submittingAction = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _loadDetail();
  }

  Future<void> _loadDetail() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final detail = await widget.apiClient.fetchAlertDetail(widget.alertId);
      if (mounted) {
        setState(() {
          _detail = detail;
          _loading = false;
        });
      }
    } catch (err) {
      if (mounted) {
        setState(() {
          _error = err.toString();
          _loading = false;
        });
      }
    }
  }

  Future<void> _triggerAction(String action) async {
    setState(() => _submittingAction = true);
    try {
      final res = await widget.apiClient.performAlertAction(
        alertId: widget.alertId,
        action: action,
      );
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(res.message)),
      );
      await _loadDetail();
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Action failed: $err')),
        );
      }
    } finally {
      if (mounted) {
        setState(() => _submittingAction = false);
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

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: Text('Alert #${widget.alertId}')),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : _error != null
              ? Center(child: Padding(padding: const EdgeInsets.all(24), child: Text(_error!)))
              : _buildBody(theme, _detail!),
    );
  }

  Widget _buildBody(ThemeData theme, AlertDetail detail) {
    final alert = detail.alert;
    final event = detail.event;
    final sevColor = _severityColor(alert.severity);
    final componentScores =
        (alert.evidence['component_scores'] as Map<String, dynamic>?) ?? {};
    final piiCounts =
        (alert.evidence['pii_entity_counts'] as Map<String, dynamic>?) ?? {};
    final piiFindings = (alert.evidence['pii_findings'] as List<dynamic>?) ?? [];

    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Row(
              children: [
                CircleAvatar(
                  radius: 30,
                  backgroundColor: sevColor.withValues(alpha: 0.18),
                  child: Text(
                    '${alert.riskScore}',
                    style: theme.textTheme.headlineSmall?.copyWith(
                      color: sevColor,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ),
                const SizedBox(width: 16),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        alert.title,
                        style: theme.textTheme.titleMedium?.copyWith(fontWeight: FontWeight.bold),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        'Severity: ${alert.severity.toUpperCase()} • Status: ${alert.status}',
                        style: TextStyle(color: sevColor, fontWeight: FontWeight.w600),
                      ),
                    ],
                  ),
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
                Text('Risk Engine Breakdown', style: theme.textTheme.titleSmall),
                const SizedBox(height: 8),
                Text(alert.reason),
                const SizedBox(height: 12),
                _ScoreBar(
                  label: 'Presidio PII Score (45%)',
                  value: ((componentScores['pii_score'] as num?) ?? 0).toDouble(),
                ),
                const SizedBox(height: 8),
                _ScoreBar(
                  label: 'TF-IDF Content Score (30%)',
                  value: ((componentScores['content_score'] as num?) ?? 0).toDouble(),
                ),
                const SizedBox(height: 8),
                _ScoreBar(
                  label: 'Isolation Forest Behavior (25%)',
                  value: ((componentScores['behavior_score'] as num?) ?? 0).toDouble(),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        if (piiCounts.isNotEmpty || piiFindings.isNotEmpty)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Redacted PII Findings', style: theme.textTheme.titleSmall),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    runSpacing: 6,
                    children: [
                      for (final entry in piiCounts.entries)
                        Chip(label: Text('${entry.key}: ${entry.value}')),
                    ],
                  ),
                  const SizedBox(height: 8),
                  for (final raw in piiFindings.take(6))
                    if (raw is Map<String, dynamic>)
                      Text(
                        '• ${raw['entity_type']}: ${raw['masked_value']} (conf ${raw['score']})',
                        style: theme.textTheme.bodySmall,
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
                Text('Endpoint Event Telemetry', style: theme.textTheme.titleSmall),
                const SizedBox(height: 8),
                _MetaRow('Device', event.deviceId),
                _MetaRow('User', event.username),
                _MetaRow('Event Type', event.eventType),
                _MetaRow('Channel', event.sourceChannel),
                if (event.driveLetter != null) _MetaRow('USB Drive', event.driveLetter!),
                if (event.fileName != null) _MetaRow('File Name', event.fileName!),
                if (event.filePath != null) _MetaRow('Path', event.filePath!),
                if (event.redactedExcerpt != null)
                  _MetaRow('Masked Preview', event.redactedExcerpt!),
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        Text('Incident Response Actions', style: theme.textTheme.titleSmall),
        const SizedBox(height: 8),
        Row(
          children: [
            Expanded(
              child: FilledButton.tonalIcon(
                onPressed: _submittingAction ? null : () => _triggerAction('acknowledge'),
                icon: const Icon(Icons.check_circle_outline),
                label: const Text('Acknowledge'),
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: FilledButton.tonalIcon(
                onPressed: _submittingAction ? null : () => _triggerAction('escalate'),
                icon: const Icon(Icons.priority_high),
                label: const Text('Escalate'),
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        FilledButton.icon(
          style: FilledButton.styleFrom(
            backgroundColor: Colors.redAccent.shade700,
            foregroundColor: Colors.white,
            padding: const EdgeInsets.symmetric(vertical: 14),
          ),
          onPressed: _submittingAction ? null : () => _triggerAction('simulate_block'),
          icon: const Icon(Icons.block),
          label: const Text('Simulate Quarantine / Block (Demo Only)'),
        ),
        const SizedBox(height: 6),
        Text(
          'Note: User-mode monitoring detects transfers after creation/write and records a simulated quarantine state in audit logs.',
          style: theme.textTheme.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
          ),
        ),
      ],
    );
  }
}

class _ScoreBar extends StatelessWidget {
  final String label;
  final double value;

  const _ScoreBar({required this.label, required this.value});

  @override
  Widget build(BuildContext context) {
    final normalized = (value.clamp(0, 100)) / 100.0;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(label, style: Theme.of(context).textTheme.bodySmall),
            Text('${value.toStringAsFixed(1)} / 100',
                style: Theme.of(context).textTheme.bodySmall),
          ],
        ),
        const SizedBox(height: 4),
        LinearProgressIndicator(value: normalized, minHeight: 7),
      ],
    );
  }
}

class _MetaRow extends StatelessWidget {
  final String label;
  final String value;

  const _MetaRow(this.label, this.value);

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 110,
            child: Text(
              label,
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
            ),
          ),
          Expanded(
            child: Text(value, style: Theme.of(context).textTheme.bodySmall),
          ),
        ],
      ),
    );
  }
}

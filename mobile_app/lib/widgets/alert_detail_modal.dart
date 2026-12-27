import 'package:material_ui/material_ui.dart';

import '../models/dlp_models.dart';
import '../services/api_client.dart';
import '../theme/sentinel_theme.dart';
import 'risk_gauge.dart';

Future<void> showAlertDetailsDialog({
  required BuildContext context,
  required DlpApiClient apiClient,
  required int alertId,
  VoidCallback? onUpdated,
}) async {
  await showDialog<void>(
    context: context,
    builder: (_) => Dialog(
      backgroundColor: SentinelColors.surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: BorderSide(color: SentinelColors.border),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 640, maxHeight: 620),
        child: _AlertDetailsPanel(
          apiClient: apiClient,
          alertId: alertId,
          isDialog: true,
          onUpdated: onUpdated,
        ),
      ),
    ),
  );
}

class AlertDetailsPanel extends StatelessWidget {
  final DlpApiClient apiClient;
  final int alertId;
  final VoidCallback? onUpdated;

  const AlertDetailsPanel({
    super.key,
    required this.apiClient,
    required this.alertId,
    this.onUpdated,
  });

  @override
  Widget build(BuildContext context) {
    return _AlertDetailsPanel(
      apiClient: apiClient,
      alertId: alertId,
      isDialog: false,
      onUpdated: onUpdated,
    );
  }
}

class _AlertDetailsPanel extends StatefulWidget {
  final DlpApiClient apiClient;
  final int alertId;
  final bool isDialog;
  final VoidCallback? onUpdated;

  const _AlertDetailsPanel({
    required this.apiClient,
    required this.alertId,
    required this.isDialog,
    this.onUpdated,
  });

  @override
  State<_AlertDetailsPanel> createState() => _AlertDetailsPanelState();
}

class _AlertDetailsPanelState extends State<_AlertDetailsPanel> {
  AlertDetail? _detail;
  bool _loading = true;
  bool _submitting = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final d = await widget.apiClient.fetchAlertDetail(widget.alertId);
      if (mounted) {
        setState(() {
          _detail = d;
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

  Future<void> _act(String action) async {
    setState(() => _submitting = true);
    try {
      final res = await widget.apiClient.performAlertAction(
        alertId: widget.alertId,
        action: action,
      );
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(res.message)));
      widget.onUpdated?.call();
      await _load();
    } catch (err) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Failed: $err')));
      }
    } finally {
      if (mounted) setState(() => _submitting = false);
    }
  }

  List<String> _buildTopReasons(AlertDetail detail) {
    final reasons = <String>[];
    final piiCounts = (detail.alert.evidence['pii_entity_counts'] as Map<String, dynamic>?) ?? {};
    if (piiCounts.isNotEmpty) {
      final parts = piiCounts.entries.map((e) => '${e.value} ${e.key}').join(', ');
      reasons.add('Sensitive PII detected ($parts)');
    }
    final floors = (detail.alert.evidence['policy_floors_applied'] as List<dynamic>?) ?? [];
    for (final f in floors) {
      reasons.add('Policy trigger: ${f.toString().replaceAll('_', ' ')}');
    }
    if (detail.alert.evidence['behavior_is_anomaly'] == true) {
      reasons.add('Isolation Forest behavioral anomaly (${detail.event.sourceChannel})');
    }
    final topTerms = (detail.alert.evidence['content_top_terms'] as List<dynamic>?) ?? [];
    if (topTerms.isNotEmpty) {
      reasons.add('Confidential terms: ${topTerms.take(4).join(', ')}');
    }
    if (reasons.isEmpty) {
      reasons.add(detail.alert.reason);
    }
    return reasons.take(3).toList();
  }

  String _formatBytes(int? bytes) {
    if (bytes == null) return 'N/A';
    if (bytes >= 1048576) return '${(bytes / 1048576).toStringAsFixed(2)} MB';
    if (bytes >= 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    return '$bytes B';
  }

  @override
  Widget build(BuildContext context) {
    if (_loading) {
      return const Padding(
        padding: EdgeInsets.all(36),
        child: Center(child: CircularProgressIndicator()),
      );
    }
    if (_error != null || _detail == null) {
      return Padding(
        padding: const EdgeInsets.all(24),
        child: Text(_error ?? 'Unable to load alert.'),
      );
    }

    final detail = _detail!;
    final alert = detail.alert;
    final event = detail.event;
    final scores = (alert.evidence['component_scores'] as Map<String, dynamic>?) ?? {};
    final piiScore = ((scores['pii_score'] as num?) ?? 0).toDouble();
    final contentScore = ((scores['content_score'] as num?) ?? 0).toDouble();
    final behaviorScore = ((scores['behavior_score'] as num?) ?? 0).toDouble();
    final reasons = _buildTopReasons(detail);
    final piiFindings = (alert.evidence['pii_findings'] as List<dynamic>?) ?? [];

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (widget.isDialog)
            Row(
              children: [
                Icon(Icons.warning_amber_rounded, color: SentinelColors.critical),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    'Alert Details (#${alert.id})',
                    style: const TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
                  ),
                ),
                IconButton(
                  onPressed: () => Navigator.of(context).pop(),
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
          if (widget.isDialog) const Divider(height: 20),
          LayoutBuilder(
            builder: (ctx, box) {
              final narrow = box.maxWidth < 460;
              final gauge = RiskScoreGauge(
                score: alert.riskScore,
                severityLabel: alert.severity,
                size: 128,
              );
              final meta = Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  _KvRow('User', event.username),
                  _KvRow('Device', event.deviceId),
                  _KvRow('Event', '${event.eventType}${event.driveLetter != null ? ' (${event.driveLetter})' : ''}'),
                  _KvRow('File', event.fileName ?? 'N/A'),
                  _KvRow('Size', _formatBytes(event.fileSizeBytes)),
                  _KvRow('Status', alert.status.replaceAll('_', ' ').toUpperCase()),
                ],
              );
              if (narrow) {
                return Column(
                  children: [gauge, const SizedBox(height: 16), meta],
                );
              }
              return Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  gauge,
                  const SizedBox(width: 24),
                  Expanded(child: meta),
                ],
              );
            },
          ),
          const SizedBox(height: 18),
          LayoutBuilder(
            builder: (ctx, box) {
              final breakdown = Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('Risk Breakdown', style: TextStyle(fontWeight: FontWeight.bold)),
                  const SizedBox(height: 10),
                  _FactorBar('Presidio PII (45%)', piiScore, SentinelColors.critical),
                  const SizedBox(height: 8),
                  _FactorBar('Content Sensitivity (30%)', contentScore, SentinelColors.medium),
                  const SizedBox(height: 8),
                  _FactorBar('Behaviour Anomaly (25%)', behaviorScore, SentinelColors.purple),
                ],
              );
              final topReasonsWidget = Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('Top Reasons', style: TextStyle(fontWeight: FontWeight.bold)),
                  const SizedBox(height: 10),
                  for (int i = 0; i < reasons.length; i++)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          CircleAvatar(
                            radius: 10,
                            backgroundColor: SentinelColors.critical,
                            child: Text(
                              '${i + 1}',
                              style: const TextStyle(
                                fontSize: 11,
                                color: Colors.white,
                                fontWeight: FontWeight.bold,
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              reasons[i],
                              style: TextStyle(
                                fontSize: 13,
                                color: SentinelColors.textPrimary,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                ],
              );
              if (box.maxWidth < 460) {
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [breakdown, const SizedBox(height: 16), topReasonsWidget],
                );
              }
              return Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(child: breakdown),
                  const SizedBox(width: 24),
                  Expanded(child: topReasonsWidget),
                ],
              );
            },
          ),
          if (piiFindings.isNotEmpty || event.redactedExcerpt != null) ...[
            const SizedBox(height: 14),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: SentinelColors.bg,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: SentinelColors.border),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'Masked Evidence Preview',
                    style: TextStyle(fontSize: 12, fontWeight: FontWeight.bold),
                  ),
                  if (event.redactedExcerpt != null) ...[
                    const SizedBox(height: 4),
                    Text(
                      event.redactedExcerpt!,
                      style: TextStyle(fontSize: 12, color: SentinelColors.textMuted),
                    ),
                  ],
                  if (piiFindings.isNotEmpty) ...[
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 8,
                      runSpacing: 4,
                      children: [
                        for (final f in piiFindings.take(4))
                          if (f is Map<String, dynamic>)
                            Chip(
                              visualDensity: VisualDensity.compact,
                              label: Text('${f['entity_type']}: ${f['masked_value']}'),
                            ),
                      ],
                    ),
                  ],
                ],
              ),
            ),
          ],
          const SizedBox(height: 18),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              FilledButton.icon(
                style: FilledButton.styleFrom(backgroundColor: SentinelColors.primary),
                onPressed: _submitting ? null : () => _act('acknowledge'),
                icon: const Icon(Icons.check, size: 16),
                label: const Text('Acknowledge'),
              ),
              if (alert.status == 'file_quarantined')
                FilledButton.icon(
                  style: FilledButton.styleFrom(backgroundColor: SentinelColors.safe),
                  onPressed: _submitting ? null : () => _act('restore_file'),
                  icon: const Icon(Icons.restore, size: 16),
                  label: const Text('Restore File'),
                )
              else
                FilledButton.icon(
                  style: FilledButton.styleFrom(backgroundColor: SentinelColors.critical),
                  onPressed: _submitting ? null : () => _act('quarantine_file'),
                  icon: const Icon(Icons.lock_outline, size: 16),
                  label: const Text('Quarantine File'),
                ),
              FilledButton.icon(
                style: FilledButton.styleFrom(backgroundColor: SentinelColors.high),
                onPressed: _submitting ? null : () => _act('contain_threat'),
                icon: const Icon(Icons.flash_on_rounded, size: 16),
                label: const Text('Contain Threat'),
              ),
              OutlinedButton.icon(
                onPressed: _submitting ? null : () => _act('block_ip'),
                icon: const Icon(Icons.public_off_rounded, size: 16),
                label: const Text('Block IP/Port'),
              ),
              OutlinedButton.icon(
                onPressed: _submitting ? null : () => _act('block_usb'),
                icon: const Icon(Icons.usb_off_rounded, size: 16),
                label: const Text('Block USB'),
              ),
              OutlinedButton.icon(
                onPressed: _submitting ? null : () => _act('isolate_host'),
                icon: const Icon(Icons.shield_rounded, size: 16),
                label: const Text('Isolate Host'),
              ),
              OutlinedButton.icon(
                onPressed: _submitting ? null : () => _act('escalate'),
                icon: const Icon(Icons.arrow_upward, size: 16),
                label: const Text('Escalate'),
              ),
              OutlinedButton.icon(
                onPressed: _submitting ? null : () => _act('mark_false_positive'),
                icon: const Icon(Icons.cancel_outlined, size: 16),
                label: const Text('False Positive'),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            'All containment, USB, isolation, and quarantine actions write to the tamper-evident audit trail.',
            style: TextStyle(fontSize: 11, color: SentinelColors.textMuted),
          ),
        ],
      ),
    );
  }
}

class _KvRow extends StatelessWidget {
  final String label;
  final String value;

  const _KvRow(this.label, this.value);

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 5),
      child: Row(
        children: [
          SizedBox(
            width: 64,
            child: Text(
              '$label :',
              style: TextStyle(fontSize: 13, color: SentinelColors.textMuted),
            ),
          ),
          Expanded(
            child: Text(
              value,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w600),
            ),
          ),
        ],
      ),
    );
  }
}

class _FactorBar extends StatelessWidget {
  final String label;
  final double value;
  final Color color;

  const _FactorBar(this.label, this.value, this.color);

  @override
  Widget build(BuildContext context) {
    final pct = (value.clamp(0, 100)) / 100.0;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Text(label, style: TextStyle(fontSize: 12, color: SentinelColors.textMuted)),
            Text('${value.round()}%', style: const TextStyle(fontSize: 12, fontWeight: FontWeight.bold)),
          ],
        ),
        const SizedBox(height: 4),
        ClipRRect(
          borderRadius: BorderRadius.circular(4),
          child: LinearProgressIndicator(
            value: pct,
            minHeight: 7,
            backgroundColor: SentinelColors.surfaceAlt,
            valueColor: AlwaysStoppedAnimation<Color>(color),
          ),
        ),
      ],
    );
  }
}

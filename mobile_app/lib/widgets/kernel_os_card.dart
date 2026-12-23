import 'package:material_ui/material_ui.dart';

import '../models/dlp_models.dart';
import '../theme/sentinel_theme.dart';

class KernelOsSecurityCard extends StatelessWidget {
  final KernelOsPostureInfo? posture;
  final KernelLiveTelemetryInfo? liveTelemetry;
  final TextEditingController fileController;
  final TextEditingController ipController;
  final bool busy;
  final String? statusMessage;
  final VoidCallback onScanFile;
  final VoidCallback onBlockIp;
  final Future<void> Function(String ruleName) onDeleteRule;

  const KernelOsSecurityCard({
    super.key,
    required this.posture,
    required this.liveTelemetry,
    required this.fileController,
    required this.ipController,
    required this.busy,
    required this.statusMessage,
    required this.onScanFile,
    required this.onBlockIp,
    required this.onDeleteRule,
  });

  Widget _badge(String text, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(6),
        border: Border.all(color: color.withValues(alpha: 0.55)),
      ),
      child: Text(
        text,
        style: TextStyle(fontSize: 10.5, fontWeight: FontWeight.w700, color: color),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final ko = posture;
    final kl = liveTelemetry;
    final scoreColor = (ko?.securityScore ?? 0) >= 80
        ? SentinelColors.safe
        : (ko?.securityScore ?? 0) >= 60
            ? SentinelColors.medium
            : SentinelColors.critical;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.security_rounded, color: SentinelColors.cyan, size: 20),
                const SizedBox(width: 8),
                const Expanded(
                  child: Text(
                    'Windows Kernel & OS Security Engine',
                    style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                  ),
                ),
                if (ko != null) _badge('${ko.securityScore}/100 (${ko.postureGrade})', scoreColor),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              ko?.summary ?? 'Inspecting WdFilter, Defender AV, Kernel AMSI, Secure Boot & WFP Firewall...',
              style: const TextStyle(color: SentinelColors.textMuted, fontSize: 12),
            ),
            const SizedBox(height: 10),
            if (ko != null)
              Wrap(
                spacing: 8,
                runSpacing: 6,
                children: [
                  for (final s in ko.kernelServices)
                    _badge(
                      '${s.name}: ${s.status.toUpperCase()}',
                      s.status == 'running' ? SentinelColors.safe : SentinelColors.high,
                    ),
                  _badge(
                    'AMSI: ${ko.amsiReady ? "ACTIVE" : "OFF"}',
                    ko.amsiReady ? SentinelColors.safe : SentinelColors.medium,
                  ),
                  _badge('Drivers: ${ko.totalDrivers}', SentinelColors.cyan),
                  if (kl != null)
                    _badge(
                      'Sockets: ${kl.totalSockets} (${kl.flaggedSockets} flagged)',
                      kl.flaggedSockets > 0 ? SentinelColors.critical : SentinelColors.safe,
                    ),
                ],
              ),
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: fileController,
                    decoration: const InputDecoration(
                      labelText: 'Protected file for Defender + AMSI Scan',
                      isDense: true,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                ElevatedButton(
                  onPressed: busy ? null : onScanFile,
                  child: const Text('Scan OS'),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: ipController,
                    decoration: const InputDecoration(
                      labelText: 'Remote IP for WFP Outbound Block',
                      isDense: true,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                ElevatedButton(
                  style: ElevatedButton.styleFrom(backgroundColor: SentinelColors.critical),
                  onPressed: busy ? null : onBlockIp,
                  child: const Text('Block IP'),
                ),
              ],
            ),
            if (statusMessage != null) ...[
              const SizedBox(height: 10),
              Text(statusMessage!, style: const TextStyle(fontSize: 12, color: SentinelColors.cyan)),
            ],
            if ((ko?.activeFirewallRules ?? []).isNotEmpty) ...[
              const Divider(height: 18),
              Wrap(
                spacing: 8,
                runSpacing: 6,
                children: [
                  for (final r in ko!.activeFirewallRules)
                    Chip(
                      label: Text('${r['name'] ?? ''}', style: const TextStyle(fontSize: 11)),
                      onDeleted: () => onDeleteRule('${r['name'] ?? ''}'),
                    ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }
}

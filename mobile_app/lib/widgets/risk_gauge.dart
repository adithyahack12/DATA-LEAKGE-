import 'dart:math' as math;
import 'package:material_ui/material_ui.dart';

import '../theme/sentinel_theme.dart';

class RiskScoreGauge extends StatelessWidget {
  final int score;
  final String? severityLabel;
  final double size;

  const RiskScoreGauge({
    super.key,
    required this.score,
    this.severityLabel,
    this.size = 132,
  });

  @override
  Widget build(BuildContext context) {
    final clamped = score.clamp(0, 100);
    final arcColor = SentinelColors.forScore(clamped);

    return TweenAnimationBuilder<double>(
      tween: Tween<double>(begin: 0, end: clamped / 100.0),
      duration: const Duration(milliseconds: 620),
      curve: Curves.easeOutCubic,
      builder: (context, animProgress, _) {
        final displayScore = (animProgress * 100).round().clamp(0, clamped);
        final currentColor = SentinelColors.forScore(displayScore > 0 ? displayScore : clamped);
        return Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            SizedBox(
              width: size,
              height: size * 0.86,
              child: CustomPaint(
                painter: _GaugePainter(
                  progress: animProgress,
                  arcColor: arcColor,
                ),
                child: Center(
                  child: Padding(
                    padding: EdgeInsets.only(top: size * 0.08),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          '$displayScore',
                          style: TextStyle(
                            fontSize: size * 0.27,
                            fontWeight: FontWeight.bold,
                            color: SentinelColors.textPrimary,
                            height: 1.0,
                          ),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          'Risk Score',
                          style: TextStyle(
                            fontSize: size * 0.095,
                            color: SentinelColors.textMuted,
                          ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
            if (severityLabel != null) ...[
              const SizedBox(height: 4),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 3),
                decoration: BoxDecoration(
                  color: currentColor,
                  borderRadius: BorderRadius.circular(6),
                  boxShadow: [
                    BoxShadow(
                      color: currentColor.withValues(alpha: 0.35),
                      blurRadius: 10,
                      offset: const Offset(0, 2),
                    ),
                  ],
                ),
                child: Text(
                  severityLabel!.toUpperCase(),
                  style: const TextStyle(
                    color: Colors.white,
                    fontSize: 11,
                    fontWeight: FontWeight.bold,
                    letterSpacing: 0.6,
                  ),
                ),
              ),
            ],
          ],
        );
      },
    );
  }
}

class _GaugePainter extends CustomPainter {
  final double progress;
  final Color arcColor;

  const _GaugePainter({required this.progress, required this.arcColor});

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height * 0.56);
    final radius = math.min(size.width, size.height) * 0.44;
    const startAngle = math.pi * 0.78;
    const sweepTotal = math.pi * 1.44;

    final trackPaint = Paint()
      ..color = SentinelColors.surfaceAlt
      ..style = PaintingStyle.stroke
      ..strokeWidth = 10
      ..strokeCap = StrokeCap.round;

    final arcPaint = Paint()
      ..color = arcColor
      ..style = PaintingStyle.stroke
      ..strokeWidth = 10
      ..strokeCap = StrokeCap.round;

    final rect = Rect.fromCircle(center: center, radius: radius);
    canvas.drawArc(rect, startAngle, sweepTotal, false, trackPaint);
    if (progress > 0) {
      final glowPaint = Paint()
        ..color = arcColor.withValues(alpha: 0.30)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 15
        ..strokeCap = StrokeCap.round
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 7);
      canvas.drawArc(rect, startAngle, sweepTotal * progress, false, glowPaint);
      canvas.drawArc(rect, startAngle, sweepTotal * progress, false, arcPaint);
    }
  }

  @override
  bool shouldRepaint(covariant _GaugePainter oldDelegate) {
    return oldDelegate.progress != progress || oldDelegate.arcColor != arcColor;
  }
}

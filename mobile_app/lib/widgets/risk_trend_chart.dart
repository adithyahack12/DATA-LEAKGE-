import 'dart:math' as math;
import 'package:material_ui/material_ui.dart';

import '../models/dlp_models.dart';
import '../theme/sentinel_theme.dart';

class RiskTrendChart extends StatelessWidget {
  final List<DailyRiskPoint> points;
  final double height;

  const RiskTrendChart({
    super.key,
    required this.points,
    this.height = 190,
  });

  @override
  Widget build(BuildContext context) {
    if (points.isEmpty) {
      return SizedBox(
        height: height,
        child: Center(
          child: Text(
            'No 7-day trend data yet.',
            style: TextStyle(color: SentinelColors.textMuted),
          ),
        ),
      );
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        TweenAnimationBuilder<double>(
          tween: Tween<double>(begin: 0, end: 1),
          duration: const Duration(milliseconds: 680),
          curve: Curves.easeOutCubic,
          builder: (context, progress, _) {
            return SizedBox(
              height: height,
              child: CustomPaint(
                painter: _TrendPainter(points: points, progress: progress),
              ),
            );
          },
        ),
      ],
    );
  }
}

class _TrendPainter extends CustomPainter {
  final List<DailyRiskPoint> points;
  final double progress;

  const _TrendPainter({required this.points, this.progress = 1.0});

  @override
  void paint(Canvas canvas, Size size) {
    const leftPad = 34.0;
    const rightPad = 14.0;
    const topPad = 12.0;
    const bottomPad = 26.0;

    final chartW = math.max(10.0, size.width - leftPad - rightPad);
    final chartH = math.max(10.0, size.height - topPad - bottomPad);

    final gridPaint = Paint()
      ..color = SentinelColors.border.withValues(alpha: 0.7)
      ..strokeWidth = 1;

    final labelStyle = TextStyle(color: SentinelColors.textMuted, fontSize: 11);

    for (final tick in [0, 25, 50, 75, 100]) {
      final y = topPad + chartH * (1 - tick / 100.0);
      canvas.drawLine(Offset(leftPad, y), Offset(size.width - rightPad, y), gridPaint);
      final tp = TextPainter(
        text: TextSpan(text: '$tick', style: labelStyle),
        textDirection: TextDirection.ltr,
      )..layout();
      tp.paint(canvas, Offset(leftPad - tp.width - 8, y - tp.height / 2));
    }

    final count = points.length;
    double xAt(int idx) {
      if (count <= 1) return leftPad + chartW / 2;
      return leftPad + (chartW * idx / (count - 1));
    }

    double yAt(double score) {
      final clamped = score.clamp(0.0, 100.0);
      return topPad + chartH * (1 - clamped / 100.0);
    }

    // X-axis date labels
    for (int i = 0; i < count; i++) {
      final tp = TextPainter(
        text: TextSpan(text: points[i].dateLabel, style: labelStyle),
        textDirection: TextDirection.ltr,
      )..layout();
      tp.paint(canvas, Offset(xAt(i) - tp.width / 2, size.height - bottomPad + 6));
    }

    void drawSeries(List<double> values, Color color) {
      if (values.isEmpty) return;
      final linePaint = Paint()
        ..color = color
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.6
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round;

      final path = Path();
      final areaPath = Path();
      for (int i = 0; i < values.length; i++) {
        final pt = Offset(xAt(i), yAt(values[i]));
        if (i == 0) {
          path.moveTo(pt.dx, pt.dy);
          areaPath.moveTo(pt.dx, topPad + chartH);
          areaPath.lineTo(pt.dx, pt.dy);
        } else {
          path.lineTo(pt.dx, pt.dy);
          areaPath.lineTo(pt.dx, pt.dy);
        }
      }
      areaPath.lineTo(xAt(values.length - 1), topPad + chartH);
      areaPath.close();

      final sweepRight = leftPad + (chartW * progress.clamp(0.0, 1.0)) + 8.0;
      canvas.save();
      canvas.clipRect(Rect.fromLTWH(leftPad - 6.0, 0, sweepRight - (leftPad - 6.0), size.height));

      final areaPaint = Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [
            color.withValues(alpha: 0.24),
            color.withValues(alpha: 0.01),
          ],
        ).createShader(Rect.fromLTWH(leftPad, topPad, chartW, chartH));
      canvas.drawPath(areaPath, areaPaint);
      canvas.drawPath(path, linePaint);
      canvas.restore();

      final dotFill = Paint()..color = color;
      final dotBorder = Paint()
        ..color = SentinelColors.surface
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2;

      for (int i = 0; i < values.length; i++) {
        final threshold = count <= 1 ? 0.0 : i / (count - 1);
        if (progress + 0.02 < threshold) continue;
        final pt = Offset(xAt(i), yAt(values[i]));
        canvas.drawCircle(pt, 4.2, dotFill);
        canvas.drawCircle(pt, 4.2, dotBorder);
      }
    }

    drawSeries(points.map((p) => p.normalAvgScore).toList(), SentinelColors.cyan);
    drawSeries(points.map((p) => p.riskyAvgScore).toList(), SentinelColors.critical);
  }

  @override
  bool shouldRepaint(covariant _TrendPainter oldDelegate) {
    return oldDelegate.points != points || oldDelegate.progress != progress;
  }
}

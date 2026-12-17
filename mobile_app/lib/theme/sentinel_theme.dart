import 'package:material_ui/material_ui.dart';

class SentinelColors {
  static const Color bg = Color(0xFF0B1120);
  static const Color sidebar = Color(0xFF10192D);
  static const Color surface = Color(0xFF152038);
  static const Color surfaceAlt = Color(0xFF1B2945);
  static const Color border = Color(0xFF253554);

  static const Color primary = Color(0xFF2563EB);
  static const Color cyan = Color(0xFF38BDF8);
  static const Color critical = Color(0xFFEF4444);
  static const Color high = Color(0xFFF97316);
  static const Color medium = Color(0xFFF59E0B);
  static const Color safe = Color(0xFF10B981);
  static const Color purple = Color(0xFF8B5CF6);
  static const Color textPrimary = Color(0xFFF8FAFC);
  static const Color textMuted = Color(0xFF94A3B8);

  static Color forSeverity(String severity) {
    switch (severity.toLowerCase()) {
      case 'critical':
        return critical;
      case 'high':
        return high;
      case 'medium':
        return medium;
      default:
        return safe;
    }
  }

  static Color forScore(int score) {
    if (score >= 80) return critical;
    if (score >= 60) return high;
    if (score >= 30) return medium;
    return safe;
  }
}

ThemeData buildSentinelTheme() {
  return ThemeData(
    useMaterial3: true,
    brightness: Brightness.dark,
    scaffoldBackgroundColor: SentinelColors.bg,
    colorScheme: const ColorScheme.dark(
      primary: SentinelColors.primary,
      secondary: SentinelColors.cyan,
      surface: SentinelColors.surface,
      error: SentinelColors.critical,
    ),
    cardTheme: CardThemeData(
      color: SentinelColors.surface,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: const BorderSide(color: SentinelColors.border),
      ),
    ),
    dividerColor: SentinelColors.border,
  );
}

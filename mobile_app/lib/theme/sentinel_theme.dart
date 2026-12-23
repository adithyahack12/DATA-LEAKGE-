import 'package:material_ui/material_ui.dart';

class SentinelColors {
  // Exact Obsidian & Emerald SOC Palette matching the PC Web Dashboard
  static const Color bg = Color(0xFF070B0A);
  static const Color sidebar = Color(0xFF090E0D);
  static const Color surface = Color(0xFF0E1413);
  static const Color surfaceAlt = Color(0xFF141E1C);
  static const Color border = Color(0xFF1B2825);

  static const Color primary = Color(0xFF10B981);
  static const Color cyan = Color(0xFF2DD4BF);
  static const Color critical = Color(0xFFEF4444);
  static const Color high = Color(0xFFF97316);
  static const Color medium = Color(0xFFF59E0B);
  static const Color safe = Color(0xFF10B981);
  static const Color purple = Color(0xFF8B5CF6);
  static const Color textPrimary = Color(0xFFF1F5F9);
  static const Color textMuted = Color(0xFF8B9A96);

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
    if (score >= 42) return medium;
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
      onPrimary: Color(0xFF042218),
    ),
    cardTheme: CardThemeData(
      color: SentinelColors.surface,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: const BorderSide(color: SentinelColors.border),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        backgroundColor: SentinelColors.primary,
        foregroundColor: const Color(0xFF042218),
        textStyle: const TextStyle(fontWeight: FontWeight.w700),
      ),
    ),
    elevatedButtonTheme: ElevatedButtonThemeData(
      style: ElevatedButton.styleFrom(
        backgroundColor: SentinelColors.primary,
        foregroundColor: const Color(0xFF042218),
        textStyle: const TextStyle(fontWeight: FontWeight.w600),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: SentinelColors.textPrimary,
        side: const BorderSide(color: SentinelColors.border),
      ),
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: SentinelColors.sidebar,
      indicatorColor: SentinelColors.primary.withValues(alpha: 0.22),
      iconTheme: WidgetStateProperty.resolveWith((states) {
        if (states.contains(WidgetState.selected)) {
          return const IconThemeData(color: SentinelColors.cyan);
        }
        return const IconThemeData(color: SentinelColors.textMuted);
      }),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: SentinelColors.bg,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: const BorderSide(color: SentinelColors.border),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: const BorderSide(color: SentinelColors.border),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: const BorderSide(color: SentinelColors.primary, width: 1.5),
      ),
    ),
    dividerColor: SentinelColors.border,
  );
}

import 'package:material_ui/material_ui.dart';

class SentinelColors {
  static bool isDark = false;
  static String accent = 'emerald';

  static Color get bg => isDark ? const Color(0xFF070B0A) : const Color(0xFFF1F5F9);
  static Color get sidebar => isDark ? const Color(0xFF090E0D) : const Color(0xFFFFFFFF);
  static Color get surface => isDark ? const Color(0xFF0E1413) : const Color(0xFFFFFFFF);
  static Color get surfaceAlt => isDark ? const Color(0xFF141E1C) : const Color(0xFFE2E8F0);
  static Color get border => isDark ? const Color(0xFF1B2825) : const Color(0xFFCBD5E1);

  static Color get primary {
    switch (accent) {
      case 'blue':
        return isDark ? const Color(0xFF3B82F6) : const Color(0xFF2563EB);
      case 'indigo':
        return isDark ? const Color(0xFF6366F1) : const Color(0xFF4F46E5);
      case 'teal':
        return isDark ? const Color(0xFF14B8A6) : const Color(0xFF0D9488);
      default:
        return isDark ? const Color(0xFF10B981) : const Color(0xFF059669);
    }
  }

  static Color get cyan {
    switch (accent) {
      case 'blue':
        return isDark ? const Color(0xFF38BDF8) : const Color(0xFF0284C7);
      case 'indigo':
        return isDark ? const Color(0xFF818CF8) : const Color(0xFF6366F1);
      default:
        return isDark ? const Color(0xFF2DD4BF) : const Color(0xFF0891B2);
    }
  }

  static const Color critical = Color(0xFFEF4444);
  static const Color high = Color(0xFFF97316);
  static const Color medium = Color(0xFFF59E0B);
  static const Color safe = Color(0xFF10B981);
  static const Color purple = Color(0xFF8B5CF6);

  static Color get textPrimary => isDark ? const Color(0xFFF1F5F9) : const Color(0xFF0F172A);
  static Color get textMuted => isDark ? const Color(0xFF8B9A96) : const Color(0xFF475569);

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

ThemeData buildSentinelTheme({bool isDark = false, String accent = 'emerald'}) {
  SentinelColors.isDark = isDark;
  SentinelColors.accent = accent;
  final onPrimary = isDark && (accent == 'emerald' || accent == 'teal')
      ? const Color(0xFF042218)
      : Colors.white;
  return ThemeData(
    useMaterial3: true,
    brightness: isDark ? Brightness.dark : Brightness.light,
    scaffoldBackgroundColor: SentinelColors.bg,
    colorScheme: isDark
        ? ColorScheme.dark(
            primary: SentinelColors.primary,
            secondary: SentinelColors.cyan,
            surface: SentinelColors.surface,
            error: SentinelColors.critical,
            onPrimary: onPrimary,
          )
        : ColorScheme.light(
            primary: SentinelColors.primary,
            secondary: SentinelColors.cyan,
            surface: SentinelColors.surface,
            error: SentinelColors.critical,
            onPrimary: onPrimary,
          ),
    appBarTheme: AppBarTheme(
      backgroundColor: SentinelColors.sidebar,
      foregroundColor: SentinelColors.textPrimary,
      elevation: 0,
    ),
    cardTheme: CardThemeData(
      color: SentinelColors.surface,
      elevation: 0,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: SentinelColors.border),
      ),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        backgroundColor: SentinelColors.primary,
        foregroundColor: onPrimary,
        padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 13),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(11)),
        textStyle: const TextStyle(fontWeight: FontWeight.w700),
      ),
    ),
    elevatedButtonTheme: ElevatedButtonThemeData(
      style: ElevatedButton.styleFrom(
        backgroundColor: SentinelColors.primary,
        foregroundColor: onPrimary,
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(11)),
        textStyle: const TextStyle(fontWeight: FontWeight.w600),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: SentinelColors.textPrimary,
        side: BorderSide(color: SentinelColors.border),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(11)),
      ),
    ),
    pageTransitionsTheme: const PageTransitionsTheme(
      builders: {
        TargetPlatform.android: ZoomPageTransitionsBuilder(),
        TargetPlatform.iOS: ZoomPageTransitionsBuilder(),
        TargetPlatform.windows: FadeUpwardsPageTransitionsBuilder(),
        TargetPlatform.linux: FadeUpwardsPageTransitionsBuilder(),
        TargetPlatform.macOS: ZoomPageTransitionsBuilder(),
      },
    ),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: SentinelColors.sidebar,
      indicatorColor: SentinelColors.primary.withValues(alpha: 0.18),
      labelTextStyle: WidgetStateProperty.all(
        TextStyle(color: SentinelColors.textPrimary, fontSize: 11, fontWeight: FontWeight.w600),
      ),
      iconTheme: WidgetStateProperty.resolveWith((states) {
        if (states.contains(WidgetState.selected)) {
          return IconThemeData(color: SentinelColors.primary);
        }
        return IconThemeData(color: SentinelColors.textMuted);
      }),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: SentinelColors.bg,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: BorderSide(color: SentinelColors.border),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: BorderSide(color: SentinelColors.border),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(10),
        borderSide: BorderSide(color: SentinelColors.primary, width: 1.5),
      ),
    ),
    dividerColor: SentinelColors.border,
  );
}

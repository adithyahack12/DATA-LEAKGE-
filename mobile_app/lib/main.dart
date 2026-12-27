import 'package:material_ui/material_ui.dart';

import 'models/dlp_models.dart';
import 'screens/alert_detail_screen.dart';
import 'screens/dashboard_screen.dart';
import 'screens/login_screen.dart';
import 'services/api_client.dart';
import 'services/auth_storage.dart';
import 'services/notification_service.dart';
import 'services/platform_bridge_service.dart';
import 'theme/sentinel_theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const AiDlpMobileApp());
}

class AiDlpMobileApp extends StatefulWidget {
  const AiDlpMobileApp({super.key});

  @override
  State<AiDlpMobileApp> createState() => _AiDlpMobileAppState();
}

class _AiDlpMobileAppState extends State<AiDlpMobileApp> {
  final _navigatorKey = GlobalKey<NavigatorState>();
  final _storage = const AuthStorage();
  final _notifications = NotificationService();
  final _bridge = PlatformBridgeService();

  AuthSession? _session;
  String? _lastBaseUrl;
  bool _bootstrapping = true;
  bool _isDarkTheme = false;
  String _themeAccent = 'emerald';

  @override
  void initState() {
    super.initState();
    _restoreSession();
  }

  Future<void> _updateTheme({bool? isDark, String? accent}) async {
    final nextDark = isDark ?? _isDarkTheme;
    final nextAccent = accent ?? _themeAccent;
    setState(() {
      _isDarkTheme = nextDark;
      _themeAccent = nextAccent;
    });
    await _storage.saveThemePrefs(isDark: nextDark, accent: nextAccent);
  }

  @override
  void dispose() {
    _notifications.dispose();
    super.dispose();
  }

  Future<void> _restoreSession() async {
    try {
      final themePrefs = await _storage.readThemePrefs();
      _isDarkTheme = themePrefs.isDark;
      _themeAccent = themePrefs.accent;
      _bridge.requestRequiredPermissions().catchError((_) => <String, dynamic>{});
      final stored = await _storage.readSession();
      _lastBaseUrl = stored.baseUrl;
      if (stored.token != null && stored.baseUrl != null) {
        final client = DlpApiClient(
          baseUrl: stored.baseUrl!,
          accessToken: stored.token,
        );
        final user = await client.fetchMe().timeout(const Duration(seconds: 8));
        final session = AuthSession(
          accessToken: stored.token!,
          baseUrl: stored.baseUrl!,
          user: user,
        );
        await _onSessionReady(session, persist: false);
      }
    } catch (_) {
      await _storage.clearSession();
    } finally {
      if (mounted) {
        setState(() => _bootstrapping = false);
      }
    }
  }

  Future<void> _onSessionReady(AuthSession session, {bool persist = true}) async {
    if (persist) {
      await _storage.saveSession(
        token: session.accessToken,
        baseUrl: session.baseUrl,
        username: session.user.username,
      );
    }
    final client = DlpApiClient(
      baseUrl: session.baseUrl,
      accessToken: session.accessToken,
    );
    await _notifications.initializeAndRegister(
      apiClient: client,
      onForegroundAlert: (alertId, title) {
        final ctx = _navigatorKey.currentContext;
        if (ctx != null) {
          ScaffoldMessenger.of(ctx).showSnackBar(
            SnackBar(
              content: Text(title ?? 'New threat alert #$alertId'),
              action: SnackBarAction(
                label: 'View',
                onPressed: () => _openAlertFromPush(client, alertId),
              ),
            ),
          );
        }
      },
      onAlertOpened: (alertId) => _openAlertFromPush(client, alertId),
    );
    if (mounted) {
      setState(() {
        _session = session;
        _lastBaseUrl = session.baseUrl;
      });
    }
  }

  void _openAlertFromPush(DlpApiClient client, int alertId) {
    _navigatorKey.currentState?.push(
      MaterialPageRoute<void>(
        builder: (_) => AlertDetailScreen(apiClient: client, alertId: alertId),
      ),
    );
  }

  Future<void> _logout() async {
    await _storage.clearSession();
    if (mounted) {
      setState(() => _session = null);
    }
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      navigatorKey: _navigatorKey,
      title: 'SentinelDLP',
      debugShowCheckedModeBanner: false,
      theme: buildSentinelTheme(isDark: _isDarkTheme, accent: _themeAccent),
      home: _bootstrapping
          ? const Scaffold(body: Center(child: CircularProgressIndicator()))
          : _session == null
              ? LoginScreen(
                  initialBaseUrl: _lastBaseUrl,
                  onAuthenticated: (session) => _onSessionReady(session),
                )
              : DashboardScreen(
                  apiClient: DlpApiClient(
                    baseUrl: _session!.baseUrl,
                    accessToken: _session!.accessToken,
                  ),
                  username: _session!.user.username,
                  fcmReady: _notifications.isFirebaseReady,
                  isDarkTheme: _isDarkTheme,
                  themeAccent: _themeAccent,
                  onThemeChanged: (isDark, accent) => _updateTheme(isDark: isDark, accent: accent),
                  onLogout: _logout,
                ),
    );
  }
}

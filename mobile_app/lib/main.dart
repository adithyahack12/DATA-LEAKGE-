import 'package:material_ui/material_ui.dart';

import 'models/dlp_models.dart';
import 'screens/alert_detail_screen.dart';
import 'screens/dashboard_screen.dart';
import 'screens/login_screen.dart';
import 'services/api_client.dart';
import 'services/auth_storage.dart';
import 'services/notification_service.dart';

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

  AuthSession? _session;
  String? _lastBaseUrl;
  bool _bootstrapping = true;

  @override
  void initState() {
    super.initState();
    _restoreSession();
  }

  @override
  void dispose() {
    _notifications.dispose();
    super.dispose();
  }

  Future<void> _restoreSession() async {
    final stored = await _storage.readSession();
    _lastBaseUrl = stored.baseUrl;
    if (stored.token != null && stored.baseUrl != null) {
      final client = DlpApiClient(
        baseUrl: stored.baseUrl!,
        accessToken: stored.token,
      );
      try {
        final user = await client.fetchMe();
        final session = AuthSession(
          accessToken: stored.token!,
          baseUrl: stored.baseUrl!,
          user: user,
        );
        await _onSessionReady(session, persist: false);
        if (mounted) {
          setState(() => _bootstrapping = false);
        }
        return;
      } catch (_) {
        await _storage.clearSession();
      }
    }
    if (mounted) {
      setState(() => _bootstrapping = false);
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
      title: 'AI-DLP Alerts',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF0D9488),
          brightness: Brightness.dark,
        ),
      ),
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
                  onLogout: _logout,
                ),
    );
  }
}

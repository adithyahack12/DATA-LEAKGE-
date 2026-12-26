import 'package:flutter/foundation.dart';

/// Runtime configuration for connecting the SentinelDLP app to the FastAPI backend.
class AppConfig {
  static const String _envOverride = String.fromEnvironment('DLP_API_BASE_URL');
  static const String renderCloudUrl = 'https://astrasentinex.onrender.com';

  /// Uses optional `?server=` deep-link parameter, same-origin URL when served from FastAPI (`/dashboard`),
  /// LAN host port `8000` when opened from standalone Flutter Web (`:8080`), or Render Cloud on native APK
  /// unless overridden with `--dart-define=DLP_API_BASE_URL=...`.
  static String get defaultBaseUrl {
    if (_envOverride.isNotEmpty) return _envOverride;
    if (kIsWeb) {
      final serverParam = Uri.base.queryParameters['server'];
      if (serverParam != null &&
          (serverParam.startsWith('http://') || serverParam.startsWith('https://'))) {
        return serverParam.replaceAll(RegExp(r'/+$'), '');
      }
      final origin = Uri.base.origin;
      if (Uri.base.port == 8000 && origin.startsWith('http')) {
        return origin;
      }
      if (Uri.base.host.isNotEmpty && Uri.base.host != '127.0.0.1' && Uri.base.host != 'localhost') {
        return '${Uri.base.scheme}://${Uri.base.host}:8000';
      }
      return 'http://127.0.0.1:8000';
    }
    return renderCloudUrl;
  }
}

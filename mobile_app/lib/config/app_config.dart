import 'package:flutter/foundation.dart';

/// Runtime configuration for connecting the SentinelDLP app to the FastAPI backend.
class AppConfig {
  static const String _envOverride = String.fromEnvironment('DLP_API_BASE_URL');

  /// Uses same-origin URL when served directly from FastAPI (`/dashboard`),
  /// `http://127.0.0.1:8000` for standalone local web dev, and `https://astrasentinex.onrender.com` on mobile APK
  /// unless overridden with `--dart-define=DLP_API_BASE_URL=...`.
  static String get defaultBaseUrl {
    if (_envOverride.isNotEmpty) return _envOverride;
    if (kIsWeb) {
      final origin = Uri.base.origin;
      if (Uri.base.port == 8000 && origin.startsWith('http')) {
        return origin;
      }
      if (Uri.base.host.isNotEmpty && Uri.base.host != '127.0.0.1' && Uri.base.host != 'localhost') {
        return '${Uri.base.scheme}://${Uri.base.host}:8000';
      }
      return 'http://127.0.0.1:8000';
    }
    return 'https://astrasentinex.onrender.com';
  }
}

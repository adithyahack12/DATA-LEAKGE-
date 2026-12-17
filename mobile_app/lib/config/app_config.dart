import 'package:flutter/foundation.dart';

/// Runtime configuration for connecting the Flutter app to the FastAPI backend.
class AppConfig {
  static const String _envOverride = String.fromEnvironment('DLP_API_BASE_URL');

  /// Uses 127.0.0.1:8000 on Web/Desktop and 10.0.2.2:8000 on Android Emulator
  /// unless overridden with `--dart-define=DLP_API_BASE_URL=http://<ip>:8000`.
  static String get defaultBaseUrl {
    if (_envOverride.isNotEmpty) return _envOverride;
    if (kIsWeb) return 'http://127.0.0.1:8000';
    return 'http://10.0.2.2:8000';
  }
}

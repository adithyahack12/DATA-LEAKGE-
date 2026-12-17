import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// Securely persists JWT session credentials on the device.
class AuthStorage {
  static const _keyToken = 'dlp_jwt_token';
  static const _keyBaseUrl = 'dlp_base_url';
  static const _keyUsername = 'dlp_username';

  final FlutterSecureStorage _storage;

  const AuthStorage({FlutterSecureStorage? storage})
      : _storage = storage ?? const FlutterSecureStorage();

  Future<void> saveSession({
    required String token,
    required String baseUrl,
    required String username,
  }) async {
    try {
      await Future.wait([
        _storage.write(key: _keyToken, value: token),
        _storage.write(key: _keyBaseUrl, value: baseUrl),
        _storage.write(key: _keyUsername, value: username),
      ]).timeout(const Duration(seconds: 2));
    } catch (_) {}
  }

  Future<({String? token, String? baseUrl, String? username})> readSession() async {
    try {
      final values = await Future.wait([
        _storage.read(key: _keyToken),
        _storage.read(key: _keyBaseUrl),
        _storage.read(key: _keyUsername),
      ]).timeout(const Duration(seconds: 2));
      return (token: values[0], baseUrl: values[1], username: values[2]);
    } catch (_) {
      await clearSession();
      return (token: null, baseUrl: null, username: null);
    }
  }

  Future<void> clearSession() async {
    try {
      await Future.wait([
        _storage.delete(key: _keyToken),
        _storage.delete(key: _keyUsername),
      ]).timeout(const Duration(seconds: 2));
    } catch (_) {}
  }
}

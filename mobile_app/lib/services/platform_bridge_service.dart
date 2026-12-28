import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Native Android bridge for runtime permissions (Location, Storage,
/// Notifications, Bluetooth), OEM Brand/Model identification, and optional
/// Bluetooth SPP offline outage telemetry relay.
class PlatformBridgeService {
  static const MethodChannel _channel = MethodChannel('com.aidlp.ai_dlp_mobile/platform_bridge');

  Future<Map<String, dynamic>> getPermissionStatus() async {
    if (kIsWeb) {
      return {
        'platform': 'web',
        'location': true,
        'storage': true,
        'notifications': true,
        'bluetooth': false,
        'all_granted': false,
        'note': 'Web browsers prompt Location/Notification permissions on demand; Bluetooth SPP requires the Android APK.',
      };
    }
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('getPermissionStatus');
      return res ?? {'all_granted': false};
    } catch (_) {
      return {'all_granted': false, 'platform': defaultTargetPlatform.name};
    }
  }

  Future<Map<String, dynamic>> requestRequiredPermissions() async {
    if (kIsWeb) return getPermissionStatus();
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('requestRequiredPermissions');
      return res ?? {'requested': true};
    } catch (_) {
      return {'requested': false};
    }
  }

  Future<Map<String, dynamic>> getDeviceIdentity() async {
    if (kIsWeb) {
      return {'brand': '', 'model': '', 'platform': 'web'};
    }
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('getDeviceInfo');
      return res ?? {};
    } catch (_) {
      return {};
    }
  }

  Future<Map<String, dynamic>> getBluetoothStatus() async {
    if (kIsWeb) {
      return {
        'available': false,
        'enabled': false,
        'bonded_devices': <Map<String, dynamic>>[],
        'mode': 'browser_unavailable',
      };
    }
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('getBluetoothStatus');
      return res ?? {'available': false, 'enabled': false, 'bonded_devices': []};
    } catch (e) {
      return {'available': false, 'enabled': false, 'error': e.toString()};
    }
  }

  Future<Map<String, dynamic>> sendBluetoothFallback({
    required String address,
    required String payloadJson,
  }) async {
    if (kIsWeb) {
      return {
        'sent': false,
        'status': 'browser_unavailable',
        'message': 'Direct Bluetooth RFCOMM relay requires the native Android APK with BLUETOOTH_CONNECT.',
      };
    }
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('sendBluetoothFallback', {
        'address': address,
        'payload_json': payloadJson,
      });
      return res ?? {'sent': false};
    } catch (e) {
      return {'sent': false, 'status': 'error', 'message': e.toString()};
    }
  }

  Future<bool> openExternalUrl(String url) async {
    if (kIsWeb) return false;
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('openUrl', {'url': url});
      return res?['opened'] == true;
    } catch (_) {
      return false;
    }
  }
}

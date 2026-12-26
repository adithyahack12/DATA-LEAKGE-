import 'dart:async';
import 'dart:convert';

import 'ws_connector_stub.dart'
    if (dart.library.io) 'ws_connector_io.dart'
    if (dart.library.js_interop) 'ws_connector_web.dart' as connector;
import 'ws_connector_stub.dart' show WsConnection;

/// Real-time FastAPI WebSocket `/ws/telemetry` client providing live mobile push-style updates even without FCM.
class WsTelemetryService {
  WsConnection? _conn;
  Timer? _pingTimer;
  Timer? _retryTimer;
  bool _disposed = false;
  bool _connected = false;
  String? _baseUrl;
  String? _token;
  String? _deviceId;

  bool get isConnected => _connected;

  void Function(bool connected)? onConnectionChanged;
  void Function(String kind, String detail)? onTelemetryUpdate;

  void start({
    required String baseUrl,
    required String token,
    String? deviceId,
    void Function(bool connected)? onConnectionChanged,
    void Function(String kind, String detail)? onTelemetryUpdate,
  }) {
    _baseUrl = baseUrl;
    _token = token;
    _deviceId = deviceId;
    this.onConnectionChanged = onConnectionChanged;
    this.onTelemetryUpdate = onTelemetryUpdate;
    _disposed = false;
    _connect();
  }

  void attachDevice(String deviceId) {
    final clean = deviceId.trim();
    if (clean.isEmpty) return;
    _deviceId = clean;
    if (_connected) {
      _conn?.sendText(jsonEncode({'type': 'attach_device', 'device_id': clean}));
    }
  }

  String _wsUrl(String baseUrl, String token) {
    final uri = Uri.parse(baseUrl);
    final wsScheme = uri.scheme == 'https' ? 'wss' : 'ws';
    final qp = <String, String>{'token': token};
    if (_deviceId != null && _deviceId!.trim().isNotEmpty) {
      qp['device_id'] = _deviceId!.trim();
    }
    final wsUri = uri.replace(
      scheme: wsScheme,
      path: '${uri.path.replaceAll(RegExp(r'/+$'), '')}/ws/telemetry',
      queryParameters: qp,
    );
    return wsUri.toString();
  }

  Future<void> _connect() async {
    if (_disposed || _baseUrl == null || _token == null || _token!.isEmpty) return;
    _retryTimer?.cancel();
    await _closeConn();
    try {
      final url = _wsUrl(_baseUrl!, _token!);
      _conn = await connector.connectTelemetryWebSocket(
        url,
        onOpen: () {
          if (_disposed) return;
          _connected = true;
          onConnectionChanged?.call(true);
          if (_deviceId != null && _deviceId!.trim().isNotEmpty) {
            _conn?.sendText(jsonEncode({'type': 'attach_device', 'device_id': _deviceId!.trim()}));
          }
          _pingTimer?.cancel();
          _pingTimer = Timer.periodic(const Duration(seconds: 20), (_) {
            _conn?.sendText('ping');
          });
        },
        onMessage: (raw) {
          if (_disposed || raw.isEmpty) return;
          try {
            final data = jsonDecode(raw);
            if (data is Map<String, dynamic> && data['type'] == 'telemetry_update') {
              onTelemetryUpdate?.call(
                (data['kind'] ?? 'update').toString(),
                (data['detail'] ?? '').toString(),
              );
            }
          } catch (_) {}
        },
        onClose: () {
          if (_disposed) return;
          _connected = false;
          if (_deviceId != null && _deviceId!.trim().isNotEmpty) {
            _conn?.sendText(jsonEncode({'type': 'attach_device', 'device_id': _deviceId!.trim()}));
          }
          _pingTimer?.cancel();
          onConnectionChanged?.call(false);
          _scheduleReconnect();
        },
      );
    } catch (_) {
      _connected = false;
      onConnectionChanged?.call(false);
      _scheduleReconnect();
    }
  }

  void _scheduleReconnect() {
    if (_disposed) return;
    _retryTimer?.cancel();
    _retryTimer = Timer(const Duration(seconds: 6), _connect);
  }

  Future<void> _closeConn() async {
    _pingTimer?.cancel();
    final c = _conn;
    _conn = null;
    if (c != null) {
      await c.close();
    }
  }

  Future<void> dispose() async {
    _disposed = true;
    _retryTimer?.cancel();
    _pingTimer?.cancel();
    await _closeConn();
  }
}

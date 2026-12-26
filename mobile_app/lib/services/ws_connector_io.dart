import 'dart:async';
import 'dart:io';

import 'ws_connector_stub.dart';

class _IoWsConnection implements WsConnection {
  final WebSocket _socket;
  final StreamSubscription<dynamic> _sub;

  _IoWsConnection(this._socket, this._sub);

  @override
  void sendText(String text) {
    if (_socket.readyState == WebSocket.open) {
      _socket.add(text);
    }
  }

  @override
  Future<void> close() async {
    await _sub.cancel();
    await _socket.close();
  }
}

Future<WsConnection> connectTelemetryWebSocket(
  String url, {
  required WsCallback onOpen,
  required WsMessageCallback onMessage,
  required WsCallback onClose,
}) async {
  final socket = await WebSocket.connect(url).timeout(const Duration(seconds: 6));
  socket.pingInterval = const Duration(seconds: 20);
  onOpen();
  final sub = socket.listen(
    (data) => onMessage(data?.toString() ?? ''),
    onDone: onClose,
    onError: (_) => onClose(),
    cancelOnError: true,
  );
  return _IoWsConnection(socket, sub);
}

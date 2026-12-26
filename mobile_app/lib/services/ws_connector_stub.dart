typedef WsCallback = void Function();
typedef WsMessageCallback = void Function(String payload);

abstract class WsConnection {
  void sendText(String text);
  Future<void> close();
}

Future<WsConnection> connectTelemetryWebSocket(
  String url, {
  required WsCallback onOpen,
  required WsMessageCallback onMessage,
  required WsCallback onClose,
}) {
  throw UnsupportedError('WebSocket telemetry requires IO or Web platform.');
}

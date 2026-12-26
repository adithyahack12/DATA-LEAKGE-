import 'dart:js_interop';

import 'ws_connector_stub.dart';

@JS('WebSocket')
extension type _BrowserWebSocket._(JSObject _) implements JSObject {
  external factory _BrowserWebSocket(String url);
  external void send(JSAny data);
  external void close([int? code, String? reason]);
  external set onopen(JSFunction? fn);
  external set onmessage(JSFunction? fn);
  external set onerror(JSFunction? fn);
  external set onclose(JSFunction? fn);
}

@JS()
extension type _MessageEvent._(JSObject _) implements JSObject {
  external JSAny? get data;
}

class _WebWsConnection implements WsConnection {
  final _BrowserWebSocket _ws;
  _WebWsConnection(this._ws);

  @override
  void sendText(String text) {
    try {
      _ws.send(text.toJS);
    } catch (_) {}
  }

  @override
  Future<void> close() async {
    _ws.onopen = null;
    _ws.onmessage = null;
    _ws.onerror = null;
    _ws.onclose = null;
    try {
      _ws.close();
    } catch (_) {}
  }
}

Future<WsConnection> connectTelemetryWebSocket(
  String url, {
  required WsCallback onOpen,
  required WsMessageCallback onMessage,
  required WsCallback onClose,
}) async {
  final ws = _BrowserWebSocket(url);
  ws.onopen = ((JSAny? _) {
    onOpen();
  }).toJS;
  ws.onmessage = ((_MessageEvent evt) {
    final raw = evt.data;
    if (raw == null) return;
    if (raw.isA<JSString>()) {
      onMessage((raw as JSString).toDart);
    } else {
      onMessage(raw.toString());
    }
  }).toJS;
  ws.onerror = ((JSAny? _) {
    onClose();
  }).toJS;
  ws.onclose = ((JSAny? _) {
    onClose();
  }).toJS;
  return _WebWsConnection(ws);
}

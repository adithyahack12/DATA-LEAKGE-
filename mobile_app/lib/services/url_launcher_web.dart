import 'dart:js_interop';

@JS('window.open')
external JSAny? _windowOpen(String url, String target);

Future<bool> openExternalWebUrlImpl(String url) async {
  try {
    _windowOpen(url, '_blank');
    return true;
  } catch (_) {
    return false;
  }
}

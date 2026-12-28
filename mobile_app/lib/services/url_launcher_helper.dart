import 'url_launcher_stub.dart'
    if (dart.library.js_interop) 'url_launcher_web.dart'
    if (dart.library.io) 'url_launcher_io.dart' as impl;

Future<bool> openExternalWebUrl(String url) => impl.openExternalWebUrlImpl(url);

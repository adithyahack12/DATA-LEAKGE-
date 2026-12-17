import 'dart:async';
import 'package:firebase_core/firebase_core.dart';
import 'package:firebase_messaging/firebase_messaging.dart';
import 'package:flutter/foundation.dart';

import 'api_client.dart';

/// Handles Firebase Cloud Messaging initialization, token sync, and alert deep-link callbacks.
class NotificationService {
  bool _initialized = false;
  StreamSubscription<RemoteMessage>? _onMessageSub;
  StreamSubscription<RemoteMessage>? _onOpenedSub;

  bool get isFirebaseReady => _initialized;

  Future<void> initializeAndRegister({
    required DlpApiClient apiClient,
    required void Function(int alertId, String? title) onForegroundAlert,
    required void Function(int alertId) onAlertOpened,
  }) async {
    if (kIsWeb) {
      // Web demo uses live polling against FastAPI unless web FirebaseOptions are added.
      _initialized = false;
      return;
    }
    try {
      if (Firebase.apps.isEmpty) {
        await Firebase.initializeApp();
      }
      _initialized = true;
    } catch (err) {
      // Allows local dashboard demo without google-services.json configured yet.
      debugPrint('Firebase not configured on device yet: $err');
      _initialized = false;
      return;
    }

    final messaging = FirebaseMessaging.instance;
    await messaging.requestPermission(alert: true, badge: true, sound: true);

    final token = await messaging.getToken();
    if (token != null && token.isNotEmpty) {
      try {
        await apiClient.registerDeviceToken(fcmToken: token);
      } catch (err) {
        debugPrint('Failed registering FCM token: $err');
      }
    }

    messaging.onTokenRefresh.listen((newToken) async {
      try {
        await apiClient.registerDeviceToken(fcmToken: newToken);
      } catch (err) {
        debugPrint('Failed refreshing FCM token: $err');
      }
    });

    await _onMessageSub?.cancel();
    _onMessageSub = FirebaseMessaging.onMessage.listen((message) {
      final alertId = _parseAlertId(message.data);
      if (alertId != null) {
        onForegroundAlert(alertId, message.notification?.title);
      }
    });

    await _onOpenedSub?.cancel();
    _onOpenedSub = FirebaseMessaging.onMessageOpenedApp.listen((message) {
      final alertId = _parseAlertId(message.data);
      if (alertId != null) {
        onAlertOpened(alertId);
      }
    });

    final initialMessage = await messaging.getInitialMessage();
    if (initialMessage != null) {
      final alertId = _parseAlertId(initialMessage.data);
      if (alertId != null) {
        onAlertOpened(alertId);
      }
    }
  }

  int? _parseAlertId(Map<String, dynamic> data) {
    final raw = data['alert_id'];
    if (raw == null) return null;
    return int.tryParse(raw.toString());
  }

  Future<void> dispose() async {
    await _onMessageSub?.cancel();
    await _onOpenedSub?.cancel();
  }
}

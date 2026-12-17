import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';

import 'package:ai_dlp_mobile/models/dlp_models.dart';
import 'package:ai_dlp_mobile/screens/alert_detail_screen.dart';
import 'package:ai_dlp_mobile/screens/audit_settings_screen.dart';
import 'package:ai_dlp_mobile/screens/dashboard_screen.dart';
import 'package:ai_dlp_mobile/screens/events_screen.dart';
import 'package:ai_dlp_mobile/screens/login_screen.dart';
import 'package:ai_dlp_mobile/services/api_client.dart';

DlpApiClient _buildMockApiClient({List<String>? actionLog}) {
  final mockHttp = MockClient((request) async {
    final path = request.url.path;
    if (path == '/api/v1/stats') {
      return http.Response(
        jsonEncode({
          'total_events': 12,
          'total_alerts': 3,
          'open_alerts': 2,
          'usb_events': 4,
          'alerts_by_severity': {'critical': 1, 'high': 1, 'medium': 1},
        }),
        200,
      );
    }
    if (path == '/api/v1/alerts') {
      return http.Response(
        jsonEncode([
          {
            'id': 42,
            'event_id': 7,
            'device_id': 'WIN11-DEMO-01',
            'severity': 'critical',
            'risk_score': 92,
            'status': 'open',
            'title': 'Critical PII activity on USB drive (E:)',
            'reason': 'Risk score 92/100',
            'evidence': {},
            'created_at': '2026-12-16T12:00:00Z',
            'updated_at': '2026-12-16T12:00:00Z',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/alerts/42') {
      return http.Response(
        jsonEncode({
          'alert': {
            'id': 42,
            'event_id': 7,
            'device_id': 'WIN11-DEMO-01',
            'severity': 'critical',
            'risk_score': 92,
            'status': 'open',
            'title': 'Critical PII activity on USB drive (E:)',
            'reason': 'Risk score 92/100',
            'evidence': {
              'component_scores': {'pii_score': 90, 'content_score': 88, 'behavior_score': 82},
              'pii_entity_counts': {'IN_AADHAAR': 1},
              'pii_findings': [
                {'entity_type': 'IN_AADHAAR', 'score': 0.95, 'masked_value': 'XXXX-XXXX-0123'}
              ],
            },
            'created_at': '2026-12-16T12:00:00Z',
            'updated_at': '2026-12-16T12:00:00Z',
          },
          'event': {
            'id': 7,
            'event_uuid': 'abc-123',
            'device_id': 'WIN11-DEMO-01',
            'username': 'student',
            'event_type': 'usb_file_created',
            'source_channel': 'usb_drive',
            'file_name': 'kyc.csv',
            'drive_letter': 'E:',
            'redacted_excerpt': 'KYC [REDACTED_NUM]',
            'occurred_at': '2026-12-16T12:00:00Z',
          },
        }),
        200,
      );
    }
    if (path == '/api/v1/alerts/42/action') {
      final body = jsonDecode(request.body) as Map<String, dynamic>;
      actionLog?.add(body['action'].toString());
      return http.Response(
        jsonEncode({
          'alert': {
            'id': 42,
            'event_id': 7,
            'device_id': 'WIN11-DEMO-01',
            'severity': 'critical',
            'risk_score': 92,
            'status': 'acknowledged',
            'title': 'Critical PII activity on USB drive (E:)',
            'reason': 'Risk score 92/100',
            'evidence': {},
            'created_at': '2026-12-16T12:00:00Z',
            'updated_at': '2026-12-16T12:01:00Z',
          },
          'simulated_enforcement': false,
          'message': 'Alert status updated to acknowledged.',
        }),
        200,
      );
    }
    if (path == '/api/v1/events') {
      return http.Response(
        jsonEncode([
          {
            'id': 7,
            'event_uuid': 'abc-123',
            'device_id': 'WIN11-DEMO-01',
            'username': 'student',
            'event_type': 'usb_file_created',
            'source_channel': 'usb_drive',
            'file_name': 'kyc.csv',
            'file_size_bytes': 1024,
            'drive_letter': 'E:',
            'redacted_excerpt': 'KYC [REDACTED_NUM]',
            'occurred_at': '2026-12-16T12:00:00Z',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/audit-logs') {
      return http.Response(
        jsonEncode([
          {
            'id': 1,
            'actor': 'analyst_demo',
            'action': 'alert_acknowledge',
            'target_type': 'alert',
            'target_id': '42',
            'details': {},
            'created_at': '2026-12-16T12:01:00Z',
          }
        ]),
        200,
      );
    }
    return http.Response('{}', 404);
  });

  return DlpApiClient(
    baseUrl: 'http://127.0.0.1:8000',
    accessToken: 'mock-jwt-token',
    httpClient: mockHttp,
  );
}

void main() {
  test('AlertDetail parses backend JSON payload with numeric alert id', () {
    final json = <String, dynamic>{
      'alert': {
        'id': 42,
        'event_id': 7,
        'device_id': 'WIN11-DEMO-01',
        'severity': 'critical',
        'risk_score': 92,
        'status': 'open',
        'title': 'Critical PII activity on USB drive (E:)',
        'reason': 'Risk score 92/100',
        'evidence': {
          'component_scores': {'pii_score': 90, 'content_score': 88, 'behavior_score': 82},
          'pii_entity_counts': {'IN_AADHAAR': 1},
        },
        'created_at': '2026-12-16T12:00:00Z',
        'updated_at': '2026-12-16T12:00:00Z',
      },
      'event': {
        'id': 7,
        'event_uuid': 'abc-123',
        'device_id': 'WIN11-DEMO-01',
        'username': 'student',
        'event_type': 'usb_file_created',
        'source_channel': 'usb_drive',
        'file_name': 'kyc.csv',
        'drive_letter': 'E:',
        'occurred_at': '2026-12-16T12:00:00Z',
      },
    };

    final detail = AlertDetail.fromJson(json);
    expect(detail.alert.id, 42);
    expect(detail.alert.riskScore, 92);
    expect(detail.event.driveLetter, 'E:');
  });

  testWidgets('LoginScreen renders backend URL, username, password, and mode toggle',
      (WidgetTester tester) async {
    await tester.pumpWidget(
      MaterialApp(
        home: LoginScreen(
          initialBaseUrl: 'http://127.0.0.1:8000',
          onAuthenticated: (_) async {},
        ),
      ),
    );

    expect(find.text('AI-DLP Mobile Console'), findsOneWidget);
    expect(find.text('Backend API URL'), findsOneWidget);
    expect(find.text('Analyst Username'), findsOneWidget);
    expect(find.text('Sign In'), findsOneWidget);

    await tester.tap(find.text('First time? Register Analyst Account'));
    await tester.pump();
    expect(find.text('Create Account & Sign In'), findsOneWidget);
  });

  testWidgets('DashboardScreen displays KPI stats and alert feed',
      (WidgetTester tester) async {
    final client = _buildMockApiClient();
    await tester.pumpWidget(
      MaterialApp(
        home: DashboardScreen(
          apiClient: client,
          username: 'analyst_demo',
          fcmReady: false,
          onLogout: () async {},
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Open Alerts'), findsOneWidget);
    final alertFinder = find.text('Critical PII activity on USB drive (E:)');
    await tester.scrollUntilVisible(
      alertFinder,
      200,
      scrollable: find.byType(Scrollable).first,
    );
    expect(alertFinder, findsOneWidget);
    expect(find.text('92'), findsOneWidget);
  });

  testWidgets('AlertDetailScreen displays masked PII and triggers Acknowledge action',
      (WidgetTester tester) async {
    final actions = <String>[];
    final client = _buildMockApiClient(actionLog: actions);
    await tester.pumpWidget(
      MaterialApp(
        home: AlertDetailScreen(apiClient: client, alertId: 42),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Alert #42'), findsOneWidget);
    expect(find.textContaining('XXXX-XXXX-0123'), findsOneWidget);

    final ackFinder = find.text('Acknowledge');
    await tester.scrollUntilVisible(ackFinder, 200);
    await tester.tap(ackFinder);
    await tester.pumpAndSettle();

    expect(actions, contains('acknowledge'));
  });

  testWidgets('EventsScreen and AuditSettingsScreen render telemetry and audit rows',
      (WidgetTester tester) async {
    final client = _buildMockApiClient();
    await tester.pumpWidget(MaterialApp(home: EventsScreen(apiClient: client)));
    await tester.pumpAndSettle();
    expect(find.text('kyc.csv'), findsOneWidget);

    await tester.pumpWidget(
      MaterialApp(
        home: AuditSettingsScreen(
          apiClient: client,
          username: 'analyst_demo',
          fcmReady: false,
          onLogout: () async {},
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('alert_acknowledge • alert #42'), findsOneWidget);
  });
}

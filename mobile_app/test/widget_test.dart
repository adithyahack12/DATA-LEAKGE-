import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';

import 'package:ai_dlp_mobile/models/dlp_models.dart';
import 'package:ai_dlp_mobile/screens/alert_detail_screen.dart';
import 'package:ai_dlp_mobile/screens/dashboard_screen.dart';
import 'package:ai_dlp_mobile/screens/login_screen.dart';
import 'package:ai_dlp_mobile/services/api_client.dart';
import 'package:ai_dlp_mobile/theme/sentinel_theme.dart';

DlpApiClient _buildMockApiClient({List<String>? actionLog}) {
  final customFolders = <String>[];
  Map<String, dynamic> drivesPayload() => {
        'partitions': [
          {
            'device': 'C:\\',
            'mountpoint': 'C:\\',
            'fstype': 'NTFS',
            'drive_type': 'Fixed Local Drive',
            'total_gb': 250.0,
            'free_gb': 90.0,
            'used_percent': 64.0,
          },
          {
            'device': 'E:\\',
            'mountpoint': 'E:\\',
            'fstype': 'NTFS',
            'drive_type': 'Fixed Local Drive',
            'total_gb': 500.0,
            'free_gb': 220.0,
            'used_percent': 56.0,
          },
        ],
        'usb_hardware': [
          {
            'pnp_id': 'USB\\VID_2D95&PID_6003\\VIVO17',
            'name': 'vivo V17 Pro',
            'manufacturer': 'vivo',
            'device_class': 'WPD/MTP Portable Device',
            'transport': 'MTP/WPD USB',
          },
        ],
        'monitored_folders': [
          {
            'path': 'E:\\major project\\protected_files',
            'drive': 'E:',
            'is_custom': false,
            'exists': true,
          },
          for (final cf in customFolders)
            {
              'path': cf,
              'drive': cf.split('\\').first,
              'is_custom': true,
              'exists': true,
            },
        ],
        'platform': 'Windows',
      };

  final mockHttp = MockClient((request) async {
    final path = request.url.path;
    if (path == '/api/v1/analytics/dashboard') {
      return http.Response(
        jsonEncode({
          'total_events': 1248,
          'total_alerts': 5,
          'open_alerts': 3,
          'simulated_blocked_count': 2,
          'mttr_seconds': 4.2,
          'usb_events': 4,
          'alerts_by_severity': {'critical': 2, 'high': 2, 'medium': 1},
          'risk_trend_7d': [
            {'date_key': '2026-12-11', 'date_label': 'Dec 11', 'normal_avg_score': 12, 'risky_avg_score': 40, 'event_count': 10, 'alert_count': 1},
            {'date_key': '2026-12-12', 'date_label': 'Dec 12', 'normal_avg_score': 14, 'risky_avg_score': 65, 'event_count': 12, 'alert_count': 2},
            {'date_key': '2026-12-13', 'date_label': 'Dec 13', 'normal_avg_score': 11, 'risky_avg_score': 55, 'event_count': 8, 'alert_count': 1},
            {'date_key': '2026-12-14', 'date_label': 'Dec 14', 'normal_avg_score': 15, 'risky_avg_score': 78, 'event_count': 16, 'alert_count': 2},
            {'date_key': '2026-12-15', 'date_label': 'Dec 15', 'normal_avg_score': 16, 'risky_avg_score': 54, 'event_count': 14, 'alert_count': 1},
            {'date_key': '2026-12-16', 'date_label': 'Dec 16', 'normal_avg_score': 12, 'risky_avg_score': 74, 'event_count': 20, 'alert_count': 2},
            {'date_key': '2026-12-17', 'date_label': 'Dec 17', 'normal_avg_score': 13, 'risky_avg_score': 94, 'event_count': 22, 'alert_count': 3},
          ],
          'top_risky_users': [
            {'username': 'rsharma', 'max_risk_score': 94, 'alert_count': 2, 'latest_device_id': 'WIN11-DEMO-01'},
            {'username': 'karthik', 'max_risk_score': 71, 'alert_count': 1, 'latest_device_id': 'WIN11-DEMO-02'},
          ],
          'devices': [
            {'device_id': 'WIN11-DEMO-01', 'username': 'rsharma', 'event_count': 18, 'alert_count': 2, 'usb_events': 3, 'last_seen_at': '2026-12-17T12:00:00Z'},
          ],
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
            'username': 'rsharma',
            'file_name': 'Employee_Salaries.xlsx',
            'event_type': 'usb_file_created',
            'severity': 'critical',
            'risk_score': 94,
            'status': 'open',
            'title': 'USB copy + PII detected in Employee_Salaries.xlsx',
            'reason': 'Risk score 94/100',
            'evidence': {
              'component_scores': {'pii_score': 90, 'content_score': 90, 'behavior_score': 70},
            },
            'created_at': '2026-12-17T11:42:00Z',
            'updated_at': '2026-12-17T11:42:00Z',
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
            'username': 'rsharma',
            'severity': 'critical',
            'risk_score': 94,
            'status': 'open',
            'title': 'USB copy + PII detected',
            'reason': 'Risk score 94/100',
            'evidence': {
              'component_scores': {'pii_score': 90, 'content_score': 90, 'behavior_score': 70},
              'pii_entity_counts': {'IN_AADHAAR': 3},
              'pii_findings': [
                {'entity_type': 'IN_AADHAAR', 'score': 0.95, 'masked_value': 'XXXX-XXXX-0123'}
              ],
              'policy_floors_applied': ['usb_exfiltration_with_high_risk_pii'],
            },
            'created_at': '2026-12-17T11:42:00Z',
            'updated_at': '2026-12-17T11:42:00Z',
          },
          'event': {
            'id': 7,
            'event_uuid': 'abc-123',
            'device_id': 'WIN11-DEMO-01',
            'username': 'rsharma',
            'event_type': 'usb_file_created',
            'source_channel': 'usb_drive',
            'file_name': 'Employee_Salaries.csv',
            'file_size_bytes': 2621440,
            'drive_letter': 'E:',
            'redacted_excerpt': 'Salary sheet [REDACTED_NUM]',
            'occurred_at': '2026-12-17T11:42:00Z',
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
            'risk_score': 94,
            'status': 'acknowledged',
            'title': 'USB copy + PII detected',
            'reason': 'Risk score 94/100',
            'evidence': {},
            'created_at': '2026-12-17T11:42:00Z',
            'updated_at': '2026-12-17T11:43:00Z',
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
            'username': 'rsharma',
            'event_type': 'usb_file_created',
            'source_channel': 'usb_drive',
            'file_name': 'Employee_Salaries.csv',
            'file_size_bytes': 1024,
            'drive_letter': 'E:',
            'redacted_excerpt': 'Salary [REDACTED_NUM]',
            'occurred_at': '2026-12-17T11:42:00Z',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/data-protection/files') {
      return http.Response(
        jsonEncode([
          {
            'file_id': 'spf_demo01',
            'key_id': 'key_demo01',
            'key_version': 1,
            'original_name': 'Board_Payroll.txt',
            'original_mime': 'text/plain',
            'original_size_bytes': 128,
            'original_sha256': 'abcd1234',
            'classification': 'restricted',
            'policy': {
              'allowed_users': [],
              'allowed_roles': ['admin', 'analyst'],
              'require_registered_device': true,
              'min_device_trust_score': 60,
              'allow_copy': false,
              'allow_download': false,
              'allow_print': false,
              'watermark_enabled': true,
              'auto_lock_seconds': 180,
            },
            'is_revoked': false,
            'is_vault_locked': false,
            'owner_username': 'admin',
            'auto_protected': false,
            'created_at': '2026-12-23T05:00:00Z',
            'updated_at': '2026-12-23T05:00:00Z',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/data-protection/backups') {
      return http.Response(
        jsonEncode([
          {
            'id': 1,
            'backup_name': 'sentineldlp_backup_v1.db',
            'backup_path': '/tmp/sentineldlp_backup_v1.db',
            'size_bytes': 16384,
            'sha256': 'feedfacecafebeef1234567890',
            'version_number': 1,
            'audit_chain_intact': true,
            'tamper_status': 'clean',
            'created_by': 'admin',
            'created_at': '2026-12-23T05:00:00Z',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/data-protection/access-logs') {
      return http.Response(
        jsonEncode([
          {
            'id': 1,
            'file_id': 'spf_demo01',
            'username': 'admin',
            'device_id': 'LAPTOP-01',
            'action': 'open',
            'allowed': true,
            'checks': [],
            'created_at': '2026-12-23T05:00:00Z',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/data-protection/files/spf_demo01/open') {
      return http.Response(
        jsonEncode({
          'allowed': true,
          'file_id': 'spf_demo01',
          'original_name': 'Board_Payroll.txt',
          'classification': 'restricted',
          'checks': [
            {'check': 'device_registration', 'passed': true, 'detail': 'Registered device LAPTOP-01'},
          ],
          'watermark_banner': 'CONFIDENTIAL - User: admin - Device: LAPTOP-01',
          'auto_lock_seconds': 180,
          'restrictions': {'copy_blocked': true, 'print_blocked': true},
          'rendered_content': 'CONFIDENTIAL PAYROLL\nTOKEN-AAD-1234-5678',
        }),
        200,
      );
    }
    if (path == '/api/v1/active-protection/overview') {
      return http.Response(
        jsonEncode({
          'usb_policy': {'mode': 'controlled_demo_enforced', 'detail': 'USB Write Guard active.'},
          'usb_devices': [
            {
              'usb_id': 'USB-ROGUE-404',
              'label': 'Unknown USB (F:)',
              'drive_letter': 'F:',
              'status': 'blocked',
              'blocked_attempts': 1,
            }
          ],
          'integrity_baselines': [
            {
              'id': 1,
              'file_name': 'Trusted_Payroll_Master.txt',
              'original_sha256': 'aabbccdd11223344',
              'current_sha256': 'aabbccdd11223344',
              'integrity_status': 'trusted',
              'trusted_version_num': 1,
            }
          ],
          'approved_applications': [],
          'app_attempts': [],
        }),
        200,
      );
    }
    if (path == '/api/v1/exposure/scan') {
      return http.Response(jsonEncode({'exposed_files': [], 'total_exposed': 0}), 200);
    }
    if (path == '/api/v1/shadow-it/inventory') {
      return http.Response(jsonEncode({'shadow_apps_detected': [], 'monitored_cloud_domains': ['mega.nz']}), 200);
    }
    if (path == '/api/v1/agents/health') {
      return http.Response('[]', 200);
    }
    if (path == '/api/v1/suppressions') {
      return http.Response('[]', 200);
    }
    if (path == '/api/v1/audit-logs') {
      return http.Response(
        jsonEncode([
          {
            'id': 1,
            'actor': 'admin',
            'action': 'alert_acknowledge',
            'target_type': 'alert',
            'target_id': '42',
            'details': {},
            'created_at': '2026-12-17T11:43:00Z',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/scanner/history') {
      return http.Response('[]', 200);
    }
    if (path == '/api/v1/scanner/link-history') {
      return http.Response('[]', 200);
    }
    if (path == '/api/v1/scanner/system-history') {
      return http.Response('[]', 200);
    }
    if (path == '/api/v1/workflows') {
      return http.Response(
        jsonEncode([
          {
            'id': 'wf_auto_quarantine_protected',
            'name': 'Auto-Quarantine AI Virus & Critical Files',
            'trigger_condition': 'Malware detected',
            'action_description': 'Move entire file to quarantine_demo/',
            'enabled': true,
            'trigger_count': 2,
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/threat-intel/iocs') {
      return http.Response(
        jsonEncode([
          {
            'id': 1,
            'ioc_type': 'domain',
            'ioc_value': 'evil-c2.example',
            'malware_family': 'RedLine',
            'source': 'URLhaus',
            'severity': 'critical',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/settings/policy') {
      return http.Response(
        jsonEncode({
          'app_name': 'AstraSentinex',
          'env': 'production',
          'allow_self_register': true,
          'jwt_expire_minutes': 480,
          'api_key_configured': true,
          'jwt_configured': true,
          'fcm_configured': false,
          'gemini_configured': true,
          'gemini_model': 'gemini-4-hydrogen',
          'ai_provider': 'gemini',
          'ai_model': 'gemini-4-hydrogen',
          'quarantine_dir': '/tmp/quarantine_demo',
        }),
        200,
      );
    }
    if (path == '/api/v1/auth/users') {
      return http.Response(
        jsonEncode([
          {'id': 1, 'username': 'admin', 'role': 'admin', 'created_at': '2026-12-22T00:00:00Z'}
        ]),
        200,
      );
    }
    if (path == '/api/v1/devices/enroll') {
      return http.Response(
        jsonEncode({
          'device_id': 'MOBILE-ADMIN-ANDROID',
          'device_name': 'admin Phone',
          'username': 'admin',
          'os_platform': 'Android (Mobile App)',
          'status': 'authorized',
          'protected_paths': [],
          'monitored_apps': [],
          'event_count': 0,
          'alert_count': 0,
          'usb_events': 0,
          'last_seen_at': '2026-12-23T05:00:00Z',
          'client_ip': '192.168.0.102',
          'connected_server': 'http://192.168.0.154:8000',
          'open_alert_count': 0,
          'critical_alert_count': 0,
          'is_secure': true,
          'security_status': 'SECURE',
        }),
        200,
      );
    }
    if (path == '/api/v1/notifications') {
      return http.Response(
        jsonEncode([
          {
            'id': 1,
            'device_id': 'MOBILE-ADMIN-ANDROID',
            'title': 'Device Connected & Secure: admin Phone',
            'message': 'Connected to http://192.168.0.154:8000 (IP: 192.168.0.102) • Verified SECURE.',
            'severity': 'safe',
            'security_status': 'SECURE',
            'connected_server': 'http://192.168.0.154:8000',
            'client_ip': '192.168.0.102',
            'checks': ['Trust Status: AUTHORIZED', 'Open Critical Threats: 0'],
            'is_read': true,
            'created_at': '2026-12-23T05:00:00Z',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/quarantine/files') {
      return http.Response(
        jsonEncode([
          {
            'file_name': 'alert_99_trojan.pdf',
            'file_size_bytes': 512,
            'sha256': 'deadbeef12345678',
            'quarantined_at': '2026-12-22T00:00:00Z',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/scanner/scan-link') {
      return http.Response(
        jsonEncode({
          'id': 3,
          'url': 'https://evil.tk/dropper.ps1',
          'host': 'evil.tk',
          'verdict': 'malicious',
          'severity': 'critical',
          'threat_score': 92,
          'threat_category': 'Malicious Link',
          'recommendation': 'Block domain immediately',
          'created_at': '2026-12-22T00:00:00Z',
        }),
        201,
      );
    }
    if (path == '/api/v1/honeyfiles') {
      if (request.method == 'POST') {
        return http.Response(
          jsonEncode({
            'id': 5,
            'canary_token': 'HF-TEST1234',
            'decoy_type': 'confidential_doc',
            'file_name': 'Q4_Acquisition_Confidential_Brief.txt',
            'file_path': '/tmp/Q4_Acquisition_Confidential_Brief.txt',
            'sha256': 'abc123',
            'trigger_count': 0,
            'created_by': 'admin',
            'created_at': '2026-12-23T10:00:00Z',
          }),
          201,
        );
      }
      return http.Response(
        jsonEncode([
          {
            'id': 5,
            'canary_token': 'HF-TEST1234',
            'decoy_type': 'confidential_doc',
            'file_name': 'Q4_Acquisition_Confidential_Brief.txt',
            'file_path': '/tmp/Q4_Acquisition_Confidential_Brief.txt',
            'sha256': 'abc123',
            'trigger_count': 0,
            'created_by': 'admin',
            'created_at': '2026-12-23T10:00:00Z',
          }
        ]),
        200,
      );
    }
    if (path == '/api/v1/predictive/forecast') {
      return http.Response(
        jsonEncode({
          'overall_predicted_risk': 68,
          'trend_direction': 'stable',
          'user_forecasts': [],
          'recommendations': ['Deploy Honeyfile decoys in protected_files/.'],
        }),
        200,
      );
    }
    if (path == '/api/v1/simulations/run') {
      return http.Response(
        jsonEncode({
          'is_simulated': true,
          'scenario': 'insider_exfiltration',
          'predicted_risk_score': 88,
          'predicted_severity': 'critical',
          'mitre_techniques': [],
          'disclaimer': 'Simulated only',
        }),
        201,
      );
    }
    if (path == '/api/v1/audit-logs/verify') {
      return http.Response(
        jsonEncode({
          'total_logs': 4,
          'chained_logs': 4,
          'intact': true,
          'message': 'Verified 4 tamper-evident hash-chained audit entries cleanly.',
        }),
        200,
      );
    }
    if (path == '/api/v1/scanner/system-scan') {
      actionLog?.add('system_scan');
      return http.Response(
        jsonEncode({
          'id': 11,
          'target_device_id': 'WIN11-DEMO-01',
          'scan_origin': 'host',
          'health_score': 75,
          'verdict': 'at_risk',
          'files_scanned': 12,
          'files_quarantined': 1,
          'viruses_found': 1,
          'viruses_prevented': 1,
          'unwanted_files_found': 1,
          'unwanted_bytes': 128,
          'processes_scanned': 8,
          'sockets_scanned': 4,
          'startup_items_checked': 2,
          'applications_audited': 2,
          'unwanted_apps_found': 1,
          'devices_total': 1,
          'devices_revoked': 0,
          'threats_found': 1,
          'virus_findings': [
            {
              'file_name': 'dropper_invoice.pdf',
              'file_path': 'C:\\protected\\dropper_invoice.pdf',
              'file_size_bytes': 2048,
              'sha256': 'deadbeef0011223344556677',
              'threat_score': 94,
              'threat_category': 'Executable / Spoofing Attack',
              'prevented': true,
            }
          ],
          'unwanted_files': [
            {
              'file_name': 'old_temp.tmp',
              'file_path': 'C:\\protected\\old_temp.tmp',
              'location_scope': 'protected',
              'file_size_bytes': 128,
              'category': 'Temp / Junk / Lock Clutter',
              'reason': 'Leftover .tmp clutter',
              'auto_removable': true,
            }
          ],
          'scanned_files': [
            {
              'file_name': 'dropper_invoice.pdf',
              'location_scope': 'protected',
              'file_size_bytes': 2048,
              'magic_label': 'PE Executable',
              'status': 'virus',
              'threat_category': 'Executable / Spoofing Attack',
            },
            {
              'file_name': 'old_temp.tmp',
              'location_scope': 'protected',
              'file_size_bytes': 128,
              'magic_label': 'Plain Text',
              'status': 'unwanted',
              'threat_category': 'Temp / Junk / Lock Clutter',
            }
          ],
          'applications': [
            {
              'app_name': 'CleanMaster Pro',
              'source': 'installed_program',
              'publisher': 'Unknown',
              'status': 'unwanted_pua',
              'reason': 'Matched PUA catalog',
            },
            {
              'app_name': 'python.exe',
              'source': 'running_process',
              'pid': 1024,
              'status': 'trusted',
              'reason': 'Standard active desktop/system application.',
            }
          ],
          'flagged_processes': [],
          'flagged_files': [],
          'created_at': '2026-12-23T11:00:00Z',
        }),
        201,
      );
    }
    if (path == '/api/v1/scanner/remove-unwanted') {
      actionLog?.add('remove_unwanted');
      return http.Response(
        jsonEncode({
          'target_device_id': 'WIN11-DEMO-01',
          'removed_count': 1,
          'bytes_freed': 128,
          'skipped_count': 0,
          'message': 'Removed 1 unwanted file(s), freeing 128 bytes.',
          'cleaned_at': '2026-12-23T11:01:00Z',
        }),
        200,
      );
    }
    if (path == '/api/v1/copilot/ask') {
      final body = jsonDecode(request.body) as Map<String, dynamic>;
      final exec = body['execute_task'] == true;
      return http.Response(
        jsonEncode({
          'answer': 'Gemini verified: 3 open alerts requiring review.',
          'highlights': ['Max score 94 on rsharma'],
          'recommended_actions': ['Quarantine flagged file'],
          'tasks': [
            {
              'task_id': 'net_port_scan',
              'title': 'Scan Network Ports & Auto-Revoke',
              'description': 'Inspects active ports and isolates suspicious bindings.',
              'endpoint': '/api/v1/kernel-os/network-scan',
            }
          ],
          if (exec) 'executed': {'ok': true, 'task_id': 'net_port_scan', 'summary': 'Port scan completed cleanly'},
          'provider': 'gemini',
          'model': 'gemini-4-hydrogen',
        }),
        200,
      );
    }
    if (path == '/api/v1/alerts/bulk-action') {
      actionLog?.add('bulk_action');
      return http.Response(
        jsonEncode({'updated_count': 1, 'message': 'Applied action cleanly.'}),
        200,
      );
    }
    if (path == '/api/v1/kernel-os/network-defense') {
      return http.Response(
        jsonEncode({
          'stability': {'stability_score': 98, 'cpu_percent': 14.0, 'memory_percent': 42.0, 'status': 'stable'},
          'mtd': {'virtual_service_ip': '10.240.0.10', 'active_service_port': 8443, 'rotation_count': 0},
          'host_ipv4_addresses': ['127.0.0.1'],
        }),
        200,
      );
    }
    if (path == '/api/v1/kernel-os/network-scan') {
      return http.Response(
        jsonEncode({'attack_detected': false, 'total_listening_ports': 4, 'revoked_count': 0}),
        200,
      );
    }
    if (path == '/api/v1/kernel-os/mtd-rotate') {
      return http.Response(
        jsonEncode({'virtual_service_ip': '10.240.12.88', 'active_service_port': 9124, 'rotation_count': 1}),
        200,
      );
    }
    if (path == '/api/v1/kernel-os/drives') {
      return http.Response(jsonEncode(drivesPayload()), 200);
    }
    if (path == '/api/v1/kernel-os/drives/folders') {
      if (request.method == 'POST') {
        final body = jsonDecode(request.body) as Map<String, dynamic>;
        final fp = (body['folder_path'] ?? '').toString();
        if (fp.isNotEmpty && !customFolders.contains(fp)) {
          customFolders.add(fp);
        }
        actionLog?.add('add_drive_folder');
        return http.Response(jsonEncode(drivesPayload()), 200);
      }
      if (request.method == 'DELETE') {
        final fp = request.url.queryParameters['folder_path'] ?? '';
        customFolders.remove(fp);
        actionLog?.add('remove_drive_folder');
        return http.Response(jsonEncode(drivesPayload()), 200);
      }
    }
    if (path == '/api/v1/history/cleanup') {
      return http.Response(
        jsonEncode({'scope': 'all', 'deleted': {'alerts': 1}, 'message': 'All module histories cleared cleanly.'}),
        200,
      );
    }
    if (path == '/api/v1/scanner/scan-file') {
      return http.Response(
        jsonEncode({
          'id': 1,
          'file_name': 'eicar.txt',
          'file_ext': '.txt',
          'file_size_bytes': 68,
          'sha256': 'abc',
          'magic_type': 'text',
          'magic_label': 'Plain Text',
          'entropy': 5.1,
          'verdict': 'malicious',
          'severity': 'critical',
          'threat_score': 100,
          'threat_category': 'Virus / Malware Signature',
          'findings': [],
          'pii_entity_counts': {},
          'recommendation': 'Quarantine immediately',
          'scanned_by': 'admin',
          'alert_id': 99,
          'created_at': '2026-12-21T12:00:00Z',
        }),
        201,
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
        'risk_score': 94,
        'status': 'open',
        'title': 'Critical PII activity on USB drive (E:)',
        'reason': 'Risk score 94/100',
        'evidence': <String, dynamic>{},
        'created_at': '2026-12-17T12:00:00Z',
        'updated_at': '2026-12-17T12:00:00Z',
      },
      'event': {
        'id': 7,
        'event_uuid': 'abc-123',
        'device_id': 'WIN11-DEMO-01',
        'username': 'rsharma',
        'event_type': 'usb_file_created',
        'source_channel': 'usb_drive',
        'file_name': 'kyc.csv',
        'drive_letter': 'E:',
        'occurred_at': '2026-12-17T12:00:00Z',
      },
    };

    final detail = AlertDetail.fromJson(json);
    expect(detail.alert.id, 42);
    expect(detail.alert.riskScore, 94);
    expect(detail.event.driveLetter, 'E:');
  });

  testWidgets('LoginScreen renders SentinelDLP branding and mode toggle',
      (WidgetTester tester) async {
    await tester.pumpWidget(
      MaterialApp(
        home: LoginScreen(
          initialBaseUrl: 'http://127.0.0.1:8000',
          onAuthenticated: (_) async {},
        ),
      ),
    );

    expect(find.text('SentinelDLP'), findsOneWidget);
    expect(find.text('AI-Driven Data Leakage Prevention'), findsOneWidget);
    expect(find.text('Server Endpoint'), findsNothing);
    expect(find.text('Sign In'), findsOneWidget);

    await tester.tap(find.text('First time? Register Analyst Account'));
    await tester.pump();
    expect(find.text('Create Account & Sign In'), findsOneWidget);
  });

  testWidgets('Desktop SentinelDLP layout renders sidebar, KPIs, 7-day trend, risky users, and alerts',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1400, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    final client = _buildMockApiClient();
    await tester.pumpWidget(
      MaterialApp(
        home: DashboardScreen(
          apiClient: client,
          username: 'admin',
          fcmReady: false,
          onLogout: () async {},
          scanStepDuration: const Duration(milliseconds: 10),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('SentinelDLP'), findsOneWidget);
    expect(find.text('Total Events'), findsOneWidget);
    expect(find.text('1248'), findsOneWidget);
    expect(find.text('Risk Trend (Last 7 Days)'), findsOneWidget);
    expect(find.text('Top Risky Users'), findsOneWidget);
    expect(find.text('rsharma'), findsWidgets);
    expect(find.text('Recent Alerts'), findsOneWidget);

    await tester.tap(find.text('Devices'));
    await tester.pumpAndSettle();
    expect(find.text('Host Drives, USB / MTP Hardware & Monitored Folders'), findsOneWidget);
    expect(find.textContaining('vivo V17 Pro'), findsWidgets);
    await tester.enterText(find.widgetWithText(TextField, r'e.g. D:\Sensitive_Finance'), r'D:\Finance_Docs');
    await tester.tap(find.text('+ Add'));
    await tester.pumpAndSettle();
    expect(find.textContaining(r'D:\Finance_Docs (CUSTOM)'), findsOneWidget);

    final drivesState = await client.fetchHostDrivesAndUsb();
    expect((drivesState['partitions'] as List).length, 2);
    final afterDel = await client.removeMonitoredFolder(r'D:\Finance_Docs');
    expect((afterDel['monitored_folders'] as List).length, 1);

    await tester.tap(find.text('Analytics'));
    await tester.pumpAndSettle();
    expect(find.text('7-Day Risk Trend (Normal vs Risky)'), findsOneWidget);

    await tester.tap(find.text('Settings'));
    await tester.pumpAndSettle();
    expect(find.text('All Host Operations & Navigation'), findsOneWidget);

    await tester.tap(find.text('Dashboard'));
    await tester.pumpAndSettle();
    expect(find.text('Total Events'), findsOneWidget);
    expect(find.text('Risk Trend (Last 7 Days)'), findsOneWidget);
  });

  testWidgets('Mobile SentinelDLP layout renders alert banner, risk gauge, and risk factors',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(420, 860);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    final client = _buildMockApiClient();
    await tester.pumpWidget(
      MaterialApp(
        home: DashboardScreen(
          apiClient: client,
          username: 'admin',
          fcmReady: false,
          onLogout: () async {},
          scanStepDuration: const Duration(milliseconds: 10),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('CRITICAL Alert'), findsOneWidget);
    expect(find.text('Device Connected & Verified SECURE'), findsOneWidget);
    expect(find.text('94'), findsOneWidget);
    expect(find.text('Risk Factors'), findsOneWidget);
    expect(find.text('View Details'), findsOneWidget);
    expect(find.text('Quarantine'), findsOneWidget);

    await tester.tap(find.text('Protect'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Copilot'));
    await tester.pumpAndSettle();
    await tester.tap(find.byIcon(Icons.apps_rounded));
    await tester.pumpAndSettle();
    await tester.tap(find.text('7-Day Analytics'));
    await tester.pumpAndSettle();
    expect(find.text('7-Day Risk Trend (Normal vs Risky)'), findsOneWidget);

    await tester.tap(find.text('Home'));
    await tester.pumpAndSettle();
    expect(find.text('Device Connected & Verified SECURE'), findsOneWidget);
  });

  test('buildSentinelTheme defaults to Light Mode and switches to Dark Mode', () {
    final light = buildSentinelTheme();
    expect(light.brightness, Brightness.light);
    final dark = buildSentinelTheme(isDark: true, accent: 'blue');
    expect(dark.brightness, Brightness.dark);
    // Reset default back to Light
    buildSentinelTheme(isDark: false, accent: 'emerald');
  });

  testWidgets('AlertDetailScreen displays masked PII and advanced SOAR actions',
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
    expect(find.text('Contain Threat'), findsOneWidget);
    expect(find.text('Quarantine File'), findsOneWidget);
    expect(find.text('Block USB'), findsOneWidget);
    expect(find.text('Isolate Host'), findsOneWidget);
    expect(find.text('False Positive'), findsOneWidget);

    final ackFinder = find.text('Acknowledge');
    await tester.scrollUntilVisible(
      ackFinder,
      200,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.tap(ackFinder);
    await tester.pumpAndSettle();

    expect(actions, contains('acknowledge'));
  });

  test('FileScanReport and HistoryCleanupResult parse backend responses', () async {
    final client = _buildMockApiClient();
    final scan = await client.scanFileBytes(fileName: 'eicar.txt', bytes: [65, 66]);
    expect(scan.verdict, 'malicious');
    expect(scan.threatScore, 100);
    final cleaned = await client.cleanupHistory('all');
    expect(cleaned.scope, 'all');
    final link = await client.scanLink('https://evil.tk/dropper.ps1');
    expect(link.verdict, 'malicious');
    expect(link.threatScore, 92);
    final cop = await client.askCopilot('Summarize');
    expect(cop.provider, 'gemini');
    expect(cop.model, 'gemini-4-hydrogen');
    final vault = await client.fetchQuarantineVault();
    expect(vault.first.fileName, 'alert_99_trojan.pdf');
  });

  testWidgets('Mobile Protect and Copilot tabs render Vault and Gemini AI',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(420, 860);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.resetPhysicalSize);

    final scanActions = <String>[];
    final client = _buildMockApiClient(actionLog: scanActions);
    await tester.pumpWidget(
      MaterialApp(
        home: DashboardScreen(
          apiClient: client,
          username: 'admin',
          fcmReady: false,
          onLogout: () async {},
          scanStepDuration: const Duration(milliseconds: 10),
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('Protect'));
    await tester.pumpAndSettle();
    expect(find.text('Genuine Device Scanner & Virus Prevention'), findsOneWidget);
    expect(find.textContaining('Unwanted Files & Apps'), findsOneWidget);

    await tester.tap(find.text('Scan Device Now'));
    await tester.pumpAndSettle();
    expect(scanActions, contains('system_scan'));
    expect(find.textContaining('Viruses: 1 (1 Prevented)'), findsOneWidget);
    expect(find.textContaining('Detected Viruses (1)'), findsOneWidget);
    expect(find.textContaining('dropper_invoice.pdf'), findsWidgets);

    final removeBtn = find.text('Remove All Unwanted');
    await tester.scrollUntilVisible(
      removeBtn,
      180,
      scrollable: find.byType(Scrollable).first,
    );
    await Scrollable.ensureVisible(tester.element(removeBtn), alignment: 0.5);
    await tester.pumpAndSettle();
    expect(find.textContaining('old_temp.tmp'), findsWidgets);
    await tester.tap(removeBtn);
    await tester.pumpAndSettle();
    expect(scanActions, contains('remove_unwanted'));
    expect(find.textContaining('Removed 1 unwanted file(s)'), findsWidgets);

    final appsChip = find.text('Apps (2)');
    await tester.scrollUntilVisible(
      appsChip,
      180,
      scrollable: find.byType(Scrollable).first,
    );
    await Scrollable.ensureVisible(tester.element(appsChip), alignment: 0.5);
    await tester.pumpAndSettle();
    await tester.tap(appsChip);
    await tester.pumpAndSettle();
    expect(find.text('python.exe'), findsOneWidget);

    final fileScannerTitle = find.text('Mobile File Virus & PII Scanner');
    await tester.scrollUntilVisible(
      fileScannerTitle,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    expect(fileScannerTitle, findsOneWidget);
    expect(find.text('Pick & Scan File'), findsOneWidget);

    final vaultTitle = find.text('Quarantine Vault (1 isolated files)');
    await tester.scrollUntilVisible(
      vaultTitle,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    expect(vaultTitle, findsOneWidget);

    await tester.tap(find.text('Copilot'));
    await tester.pumpAndSettle();
    expect(find.text('Gemini AI Security Copilot'), findsOneWidget);
    await tester.tap(find.text('Summarize posture'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Gemini verified: 3 open alerts'), findsOneWidget);
    final runTaskFinder = find.text('Run Task');
    expect(runTaskFinder, findsOneWidget);
    await Scrollable.ensureVisible(tester.element(runTaskFinder), alignment: 0.5);
    await tester.pumpAndSettle();
    await tester.tap(runTaskFinder);
    await tester.pumpAndSettle();
    expect(find.textContaining('Port scan completed cleanly'), findsOneWidget);

    await tester.tap(find.text('More'));
    await tester.pumpAndSettle();
    expect(find.text('All Host Operations & Navigation'), findsOneWidget);
    final teamUsersTitle = find.text('Team Users (1) & Account Security');
    await tester.scrollUntilVisible(
      teamUsersTitle,
      200,
      scrollable: find.byType(Scrollable).first,
    );
    expect(teamUsersTitle, findsOneWidget);

    final workflowsNavChip = find.text('Workflows & Threat Intel');
    await tester.scrollUntilVisible(
      workflowsNavChip,
      -200,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.ensureVisible(workflowsNavChip);
    await tester.pumpAndSettle();
    await tester.tap(workflowsNavChip);
    await tester.pumpAndSettle();
    expect(find.text('Automated DLP Workflows & Playbooks'), findsOneWidget);
    expect(find.textContaining('Auto-Quarantine AI Virus'), findsOneWidget);
    expect(find.textContaining('evil-c2.example'), findsOneWidget);

    final honeyTitle = find.textContaining('Digital Honeyfiles & Deception');
    await tester.scrollUntilVisible(
      honeyTitle,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    expect(honeyTitle, findsOneWidget);
    expect(find.textContaining('Q4_Acquisition_Confidential_Brief.txt'), findsOneWidget);

    final predTitle = find.text('Predictive Risk & Simulation Studio');
    await tester.scrollUntilVisible(
      predTitle,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    expect(predTitle, findsOneWidget);
    expect(find.textContaining('7D Risk 68/100'), findsOneWidget);

    await tester.tap(find.byIcon(Icons.apps_rounded));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Data Vault & Zero-Trust'));
    await tester.pumpAndSettle();
    expect(find.text('Self-Protecting Files & Intelligent Data Vault'), findsOneWidget);
    expect(find.textContaining('Board_Payroll.txt'), findsOneWidget);
    final openSandboxBtn = find.text('Open Sandbox');
    await tester.scrollUntilVisible(
      openSandboxBtn,
      200,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.ensureVisible(openSandboxBtn);
    await tester.pumpAndSettle();
    await tester.tap(openSandboxBtn);
    await tester.pumpAndSettle();
    expect(find.textContaining('Secure Sandbox: Board_Payroll.txt'), findsOneWidget);
    await tester.tap(find.text('Lock & Close'));
    await tester.pumpAndSettle();

    final apTitle = find.text('Active Data Protection Engine');
    await tester.scrollUntilVisible(
      apTitle,
      250,
      scrollable: find.byType(Scrollable).first,
    );
    expect(apTitle, findsOneWidget);
    expect(find.textContaining('Trusted_Payroll_Master.txt'), findsOneWidget);

    await tester.tap(find.byIcon(Icons.apps_rounded));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Threat Attack Graph'));
    await tester.pumpAndSettle();
    expect(find.text('Entity & Threat Attack Graph'), findsOneWidget);
  });
}

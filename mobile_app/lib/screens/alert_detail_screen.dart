import 'package:material_ui/material_ui.dart';

import '../services/api_client.dart';
import '../widgets/alert_detail_modal.dart';

class AlertDetailScreen extends StatelessWidget {
  final DlpApiClient apiClient;
  final int alertId;

  const AlertDetailScreen({
    super.key,
    required this.apiClient,
    required this.alertId,
  });

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: Text('Alert #$alertId')),
      body: AlertDetailsPanel(apiClient: apiClient, alertId: alertId),
    );
  }
}

import 'package:material_ui/material_ui.dart';

import '../models/dlp_models.dart';
import '../services/api_client.dart';

class EventsScreen extends StatefulWidget {
  final DlpApiClient apiClient;

  const EventsScreen({super.key, required this.apiClient});

  @override
  State<EventsScreen> createState() => _EventsScreenState();
}

class _EventsScreenState extends State<EventsScreen> {
  List<EndpointEventItem> _events = [];
  String? _channelFilter;
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _loadEvents();
  }

  Future<void> _loadEvents() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final items = await widget.apiClient.fetchEvents(sourceChannel: _channelFilter);
      if (!mounted) return;
      setState(() {
        _events = items;
        _loading = false;
      });
    } catch (err) {
      if (mounted) {
        setState(() {
          _error = err.toString();
          _loading = false;
        });
      }
    }
  }

  IconData _channelIcon(String channel) {
    switch (channel) {
      case 'usb_drive':
      case 'usb_device':
        return Icons.usb_rounded;
      default:
        return Icons.folder_outlined;
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Endpoint Telemetry Events'),
        actions: [
          IconButton(
            icon: const Icon(Icons.cleaning_services_outlined),
            tooltip: 'Clear Events History',
            onPressed: () async {
              await widget.apiClient.cleanupHistory('events');
              await _loadEvents();
            },
          ),
          IconButton(icon: const Icon(Icons.refresh), onPressed: _loadEvents),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: _loadEvents,
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(
                children: [
                  for (final ch in <String?>[null, 'demo_folder', 'usb_drive', 'usb_device'])
                    Padding(
                      padding: const EdgeInsets.only(right: 8),
                      child: FilterChip(
                        label: Text(ch ?? 'All Channels'),
                        selected: _channelFilter == ch,
                        onSelected: (_) {
                          setState(() => _channelFilter = ch);
                          _loadEvents();
                        },
                      ),
                    ),
                ],
              ),
            ),
            const SizedBox(height: 12),
            if (_error != null)
              Card(
                color: theme.colorScheme.errorContainer,
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: Text(_error!, style: TextStyle(color: theme.colorScheme.onErrorContainer)),
                ),
              )
            else if (_loading && _events.isEmpty)
              const Padding(
                padding: EdgeInsets.symmetric(vertical: 40),
                child: Center(child: CircularProgressIndicator()),
              )
            else if (_events.isEmpty)
              const Card(
                child: Padding(
                  padding: EdgeInsets.all(24),
                  child: Center(child: Text('No endpoint events recorded yet.')),
                ),
              )
            else
              for (final ev in _events)
                Card(
                  margin: const EdgeInsets.only(bottom: 8),
                  child: ListTile(
                    leading: Icon(_channelIcon(ev.sourceChannel), color: theme.colorScheme.primary),
                    title: Text(ev.fileName ?? ev.eventType),
                    subtitle: Text(
                      '${ev.eventType} • ${ev.sourceChannel}'
                      '${ev.driveLetter != null ? ' (${ev.driveLetter})' : ''}\n'
                      '${ev.redactedExcerpt ?? ev.filePath ?? ev.occurredAt}',
                      maxLines: 3,
                      overflow: TextOverflow.ellipsis,
                    ),
                    isThreeLine: true,
                    trailing: Text(
                      ev.fileSizeBytes != null ? '${ev.fileSizeBytes} B' : '',
                      style: theme.textTheme.labelSmall,
                    ),
                  ),
                ),
          ],
        ),
      ),
    );
  }
}

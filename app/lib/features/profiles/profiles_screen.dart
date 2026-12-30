import 'dart:convert';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/clipboard_detect.dart';
import '../../core/core_bridge.dart';
import '../../core/models.dart';
import '../../core/profile_title.dart';
import '../../core/providers.dart';
import '../../l10n/app_strings.dart';
import '../shared/state_views.dart';
import 'qr_scan_page.dart';

class ProfilesScreen extends ConsumerStatefulWidget {
  const ProfilesScreen({super.key});

  @override
  ConsumerState<ProfilesScreen> createState() => _ProfilesScreenState();
}

class _ProfilesScreenState extends ConsumerState<ProfilesScreen> {
  bool _sortByLatency = false;
  String _query = '';
  final _searchController = TextEditingController();
  bool _importing = false;
  final Set<String> _refreshingProfileIds = <String>{};
  final Set<String> _deletingProfileIds = <String>{};

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  void _clearSearch() {
    _searchController.clear();
    setState(() => _query = '');
  }

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);
    final library = ref.watch(libraryProvider);
    final activeNodeId = ref.watch(
      settingsProvider.select((s) => s.activeNodeId),
    );
    final probes = ref.watch(probeProvider);

    // One pass for per-profile counts instead of a where() scan per
    // profile card on every rebuild.
    final counts = <String, int>{};
    final nodesByProfile = <String, List<NodeProfile>>{};
    for (final node in library.nodes) {
      counts[node.profileId] = (counts[node.profileId] ?? 0) + 1;
      (nodesByProfile[node.profileId] ??= <NodeProfile>[]).add(node);
    }

    final query = _query.trim().toLowerCase();
    final nodes = library.nodes.where((node) {
      if (query.isEmpty) return true;
      return node.name.toLowerCase().contains(query) ||
          node.protocol.toLowerCase().contains(query) ||
          node.server.toLowerCase().contains(query);
    }).toList();
    if (_sortByLatency) {
      nodes.sort((a, b) {
        final am = probes[a.id]?.ms ?? 1 << 30;
        final bm = probes[b.id]?.ms ?? 1 << 30;
        final byLatency = am.compareTo(bm);
        // Stable, predictable order for untested/equal nodes.
        return byLatency != 0
            ? byLatency
            : a.name.toLowerCase().compareTo(b.name.toLowerCase());
      });
    } else {
      nodes.sort(
        (a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()),
      );
    }

    return Scaffold(
      appBar: AppBar(
        title: Text(strings.profiles),
        actions: <Widget>[
          IconButton(
            tooltip: strings.testAll,
            icon: probes.anyProbing
                ? const SizedBox(
                    width: 20,
                    height: 20,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.speed),
            onPressed: nodes.isEmpty || probes.anyProbing
                ? null
                : () => ref
                    .read(probeProvider.notifier)
                    .probeNodes(nodes, ProbeKind.real),
          ),
          IconButton(
            tooltip: strings.sortByLatency,
            icon: Icon(
              _sortByLatency ? Icons.sort : Icons.sort_by_alpha,
            ),
            onPressed: () {
              setState(() => _sortByLatency = !_sortByLatency);
              SemanticsService.announce(
                _sortByLatency ? strings.sortedByLatency : strings.sortedByName,
                Directionality.of(context),
              );
            },
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton(
        tooltip: strings.addProfile,
        onPressed: _importing ? null : () => _showAddSheet(context),
        child: _importing
            ? const SizedBox(
                width: 24,
                height: 24,
                child: CircularProgressIndicator(strokeWidth: 2),
              )
            : const Icon(Icons.add),
      ),
      body: library.loading
          ? LoadingState(label: strings.loading)
          : ListView(
              // Bottom padding clears the FAB (56dp + margins) so the
              // last card's ping buttons are reachable, not hidden
              // under the + button.
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 112),
              children: <Widget>[
                if (library.loadError != null) ...<Widget>[
                  ErrorBanner(
                    title: strings.libraryLoadFailed,
                    details: library.loadError,
                    onRetry: () => ref.read(libraryProvider.notifier).reload(),
                  ),
                  const SizedBox(height: 12),
                ],
                if (_importing) ...<Widget>[
                  BusyBanner(label: strings.importing),
                  const SizedBox(height: 12),
                ],
                if (probes.anyProbing) ...<Widget>[
                  BusyBanner(
                    label: strings.testingNodes(probes.probingCount),
                  ),
                  const SizedBox(height: 12),
                ],
                if (_refreshingProfileIds.isNotEmpty) ...<Widget>[
                  BusyBanner(label: strings.refreshing),
                  const SizedBox(height: 12),
                ],
                if (library.profiles.isEmpty && library.nodes.isEmpty)
                  EmptyState(
                    icon: Icons.folder_off_outlined,
                    title: strings.noProfilesYet,
                    message: strings.addFirstProfile,
                    actionLabel: strings.addProfile,
                    onAction: _importing ? null : () => _showAddSheet(context),
                  )
                else ...<Widget>[
                  for (final profile in library.profiles)
                    Card(
                      key: ValueKey<String>('profile-${profile.id}'),
                      child: ListTile(
                        leading: const Icon(Icons.folder_outlined),
                        title: Text(
                          profileDisplayTitle(
                            profile,
                            profileNodes: nodesByProfile[profile.id] ??
                                const <NodeProfile>[],
                            fallback: profile.isSubscription
                                ? strings.subscriptionProfile
                                : strings.importedProfile,
                          ),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                        subtitle: Text(
                          '${profile.isSubscription ? strings.subscriptionProfile : strings.importedProfile}'
                          ' • ${counts[profile.id] ?? 0} ${strings.nodes}',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                        ),
                        trailing: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: <Widget>[
                            if (profile.isSubscription)
                              IconButton(
                                tooltip: strings.refreshSubscription,
                                icon: _refreshingProfileIds.contains(profile.id)
                                    ? const SizedBox(
                                        width: 20,
                                        height: 20,
                                        child: CircularProgressIndicator(
                                          strokeWidth: 2,
                                        ),
                                      )
                                    : const Icon(Icons.refresh),
                                onPressed:
                                    _refreshingProfileIds.contains(profile.id)
                                        ? null
                                        : () => _refresh(profile),
                              ),
                            IconButton(
                              tooltip: strings.delete,
                              icon: _deletingProfileIds.contains(profile.id)
                                  ? const SizedBox(
                                      width: 20,
                                      height: 20,
                                      child: CircularProgressIndicator(
                                        strokeWidth: 2,
                                      ),
                                    )
                                  : const Icon(Icons.delete_outline),
                              onPressed:
                                  _deletingProfileIds.contains(profile.id)
                                      ? null
                                      : () => _confirmDelete(profile),
                            ),
                          ],
                        ),
                      ),
                    ),
                  const SizedBox(height: 16),
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: Text(
                          strings.nodes,
                          style: Theme.of(context).textTheme.titleMedium,
                        ),
                      ),
                      Text(
                        strings.nodesShown(nodes.length, library.nodes.length),
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    key: const ValueKey<String>('node-search'),
                    controller: _searchController,
                    decoration: InputDecoration(
                      labelText: strings.searchNodes,
                      prefixIcon: const Icon(Icons.search),
                      suffixIcon: _query.isEmpty
                          ? null
                          : IconButton(
                              tooltip: strings.clearSearch,
                              icon: const Icon(Icons.clear),
                              onPressed: _clearSearch,
                            ),
                      border: const OutlineInputBorder(),
                      isDense: true,
                    ),
                    onChanged: (value) => setState(() => _query = value),
                  ),
                  const SizedBox(height: 8),
                  if (library.nodes.isEmpty)
                    EmptyState(
                      icon: Icons.cloud_off_outlined,
                      title: strings.noNodes,
                    )
                  else if (nodes.isEmpty)
                    EmptyState(
                      icon: Icons.search_off_outlined,
                      title: strings.noMatchingNodes,
                      actionLabel: strings.clearSearch,
                      onAction: _clearSearch,
                    ),
                  for (final node in nodes)
                    NodeCard(
                      key: ValueKey<String>('node-${node.id}'),
                      node: node,
                      selected: activeNodeId == node.id,
                      latencyText: _latencyText(
                        probes[node.id],
                        probing: probes.isProbing(node.id),
                        strings: strings,
                      ),
                      probing: probes.isProbing(node.id),
                      onTap: () => _selectNode(node),
                      onTcpPing: () => ref
                          .read(probeProvider.notifier)
                          .probeNodes(<NodeProfile>[node], ProbeKind.tcp),
                      onRealDelay: () => ref
                          .read(probeProvider.notifier)
                          .probeNodes(<NodeProfile>[node], ProbeKind.real),
                    ),
                  if (library.mtproto.isNotEmpty) ...<Widget>[
                    const SizedBox(height: 16),
                    Text(
                      strings.mtproto,
                      style: Theme.of(context).textTheme.titleMedium,
                    ),
                    for (final proxy in library.mtproto)
                      Card(
                        key: ValueKey<String>('mtproto-${proxy.id}'),
                        child: Padding(
                          padding: const EdgeInsets.fromLTRB(16, 12, 8, 12),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                proxy.name,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: Theme.of(context).textTheme.titleSmall,
                              ),
                              const SizedBox(height: 4),
                              Row(
                                children: <Widget>[
                                  const Chip(
                                    label: Text('MTP'),
                                    visualDensity: VisualDensity.compact,
                                  ),
                                  const SizedBox(width: 8),
                                  Expanded(
                                    child: Text(
                                      '${proxy.host}:${proxy.port}'
                                      '${_latencyText(probes[proxy.id], probing: probes.isProbing(proxy.id), strings: strings)}',
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                    ),
                                  ),
                                  // Fixed slot: spinner and buttons
                                  // occupy the same width.
                                  SizedBox(
                                    width: 144,
                                    child: probes.isProbing(proxy.id)
                                        ? const Center(
                                            child: SizedBox(
                                              width: 20,
                                              height: 20,
                                              child: CircularProgressIndicator(
                                                strokeWidth: 2,
                                              ),
                                            ),
                                          )
                                        : Row(
                                            mainAxisAlignment:
                                                MainAxisAlignment.end,
                                            children: <Widget>[
                                              IconButton(
                                                tooltip: strings.tcpPing,
                                                icon: const Icon(
                                                  Icons.network_ping,
                                                ),
                                                onPressed: () => ref
                                                    .read(
                                                  probeProvider.notifier,
                                                )
                                                    .probeMtProto(
                                                  <MtProtoProxy>[proxy],
                                                ),
                                              ),
                                              IconButton(
                                                tooltip: strings.openInTelegram,
                                                icon: const Icon(
                                                  Icons.send_outlined,
                                                ),
                                                onPressed: () =>
                                                    _openTelegram(proxy),
                                              ),
                                              IconButton(
                                                tooltip: strings.copy,
                                                icon: const Icon(
                                                  Icons.copy_outlined,
                                                ),
                                                onPressed: () =>
                                                    _copyTelegramLink(proxy),
                                              ),
                                            ],
                                          ),
                                  ),
                                ],
                              ),
                            ],
                          ),
                        ),
                      ),
                  ],
                ],
              ],
            ),
    );
  }

  Future<void> _selectNode(NodeProfile node) async {
    final strings = AppStrings.of(context);
    final wasRunning = ref.read(connectionProvider).running;
    await ref.read(settingsProvider.notifier).selectNode(node);
    if (!mounted) return;
    if (wasRunning) {
      // Switching while connected: Home phase/notice report progress.
      await ref.read(connectionProvider.notifier).connect(node);
    } else {
      _showMessage(strings.nodeSelected(node.name));
    }
  }

  Future<void> _refresh(Profile profile) async {
    final strings = AppStrings.of(context);
    setState(() => _refreshingProfileIds.add(profile.id));
    try {
      await ref.read(libraryProvider.notifier).refreshSubscription(profile);
      if (!mounted) return;
      _showMessage(strings.subscriptionRefreshed);
    } on Object catch (e) {
      ref.read(diagnosticsLogProvider).add('subscription refresh failed: $e');
      if (!mounted) return;
      _showMessage('${strings.refreshFailed}: $e');
    } finally {
      if (mounted) {
        setState(() => _refreshingProfileIds.remove(profile.id));
      }
    }
  }

  Future<void> _confirmDelete(Profile profile) async {
    final strings = AppStrings.of(context);
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(strings.deleteProfileTitle),
        content: Text(strings.deleteProfileBody),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(strings.cancel),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(strings.delete),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    setState(() => _deletingProfileIds.add(profile.id));
    try {
      await ref.read(libraryProvider.notifier).deleteProfile(profile);
      if (!mounted) return;
      _showMessage(strings.profileDeleted);
    } on Object catch (e) {
      ref.read(diagnosticsLogProvider).add('profile delete failed: $e');
      if (!mounted) return;
      _showMessage('${strings.importFailed}: $e');
    } finally {
      if (mounted) {
        setState(() => _deletingProfileIds.remove(profile.id));
      }
    }
  }

  String _latencyText(
    ProbeResult? result, {
    required bool probing,
    required AppStrings strings,
  }) {
    if (probing) return '  •  …';
    if (result == null) return '';
    if (result.ms != null) return '  •  ${result.ms} ${strings.ms}';
    return result.failure == ProbeFailure.timeout
        ? '  •  ${strings.timeout}'
        : '  •  ${strings.probeFailed}';
  }

  Future<String?> _telegramLink(MtProtoProxy proxy) async {
    final secret = await ref.read(secureStoreProvider).read(proxy.secretKey);
    if (secret == null || secret.isEmpty) return null;
    return 'tg://proxy?server=${Uri.encodeQueryComponent(proxy.host)}'
        '&port=${proxy.port}'
        '&secret=${Uri.encodeQueryComponent(secret)}';
  }

  Future<void> _openTelegram(MtProtoProxy proxy) async {
    final strings = AppStrings.of(context);
    final link = await _telegramLink(proxy);
    if (link == null) {
      if (mounted) _showMessage(strings.telegramLinkUnavailable);
      return;
    }
    final launched = await launchUrl(Uri.parse(link));
    if (!launched && mounted) {
      await _copyTelegramLink(proxy);
    }
  }

  Future<void> _copyTelegramLink(MtProtoProxy proxy) async {
    final strings = AppStrings.of(context);
    final link = await _telegramLink(proxy);
    if (link == null) {
      if (mounted) _showMessage(strings.telegramLinkUnavailable);
      return;
    }
    if (!mounted) return;
    await Clipboard.setData(ClipboardData(text: link));
    if (!mounted) return;
    _showMessage(strings.copied);
  }

  void _showAddSheet(BuildContext context) {
    final strings = AppStrings.of(context);
    showModalBottomSheet<void>(
      context: context,
      showDragHandle: true,
      builder: (sheetContext) {
        return SafeArea(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              ListTile(
                leading: const Icon(Icons.content_paste),
                title: Text(strings.pasteClipboard),
                onTap: () async {
                  Navigator.of(sheetContext).pop();
                  final data = await Clipboard.getData(Clipboard.kTextPlain);
                  final text = data?.text?.trim() ?? '';
                  if (!mounted) return;
                  if (text.isEmpty) {
                    _showMessage(strings.clipboardEmpty);
                    return;
                  }
                  await _import(text);
                },
              ),
              ListTile(
                leading: const Icon(Icons.qr_code_scanner),
                title: Text(strings.scanQr),
                onTap: () async {
                  Navigator.of(sheetContext).pop();
                  final scanned = await Navigator.of(context).push<String>(
                    MaterialPageRoute<String>(
                      builder: (_) => const QrScanPage(),
                    ),
                  );
                  if (scanned != null && scanned.isNotEmpty && mounted) {
                    await _import(scanned);
                  }
                },
              ),
              ListTile(
                leading: const Icon(Icons.file_open_outlined),
                title: Text(strings.importFile),
                onTap: () async {
                  Navigator.of(sheetContext).pop();
                  await _importFile();
                },
              ),
              const SizedBox(height: 16),
            ],
          ),
        );
      },
    );
  }

  Future<void> _importFile() async {
    final strings = AppStrings.of(context);
    final picked = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: const <String>[
        'conf', 'zip', 'json', 'txt', 'yaml', 'yml', 'ovpn',
        'nm', 'npv', 'npv2', 'npv3', 'npv4', 'npvt', 'npvs', 'slip',
      ],
      withData: true,
    );
    if (picked == null || picked.files.isEmpty) return;
    final file = picked.files.single;
    final bytes = file.bytes;
    if (bytes == null) {
      if (mounted) _showMessage(strings.fileReadFailed);
      return;
    }
    final extension = (file.extension ?? '').toLowerCase();
    final raw = extension == 'zip'
        ? base64Encode(bytes)
        : utf8.decode(bytes, allowMalformed: true);
    await _import(raw);
  }

  Future<void> _import(String raw) async {
    final strings = AppStrings.of(context);
    final kind = classifyImport(raw);
    if (kind == ImportKind.unknown) {
      _showMessage(strings.unknownFormat);
      return;
    }
    setState(() => _importing = true);
    try {
      final count =
          await ref.read(libraryProvider.notifier).importRaw(raw, kind);
      if (!mounted) return;
      _showMessage(
        count > 0 ? strings.importedCount(count) : strings.imported,
      );
    } on Object catch (e) {
      ref.read(diagnosticsLogProvider).add('import failed: $e');
      if (!mounted) return;
      _showMessage('${strings.importFailed}: $e');
    } finally {
      if (mounted) setState(() => _importing = false);
    }
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(message)));
  }
}

/// One node row. Two-row layout: the name gets the full card width on
/// the first row (single line, ellipsis), and protocol/host/actions
/// share the second. The old single ListTile squeezed the title
/// between a protocol chip and an Active chip + two icon buttons, so
/// at phone widths the name wrapped one word per line. Directional
/// layout (Row/Expanded) keeps it correct in RTL too.
class NodeCard extends StatelessWidget {
  const NodeCard({
    super.key,
    required this.node,
    required this.selected,
    required this.latencyText,
    required this.probing,
    required this.onTap,
    required this.onTcpPing,
    required this.onRealDelay,
  });

  final NodeProfile node;
  final bool selected;
  final String latencyText;
  final bool probing;
  final VoidCallback onTap;
  final VoidCallback onTcpPing;
  final VoidCallback onRealDelay;

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);
    final theme = Theme.of(context);
    return Card(
      child: Semantics(
        button: true,
        selected: selected,
        label:
            selected ? '${strings.selectedNodeLabel}: ${node.name}' : node.name,
        child: InkWell(
          onTap: onTap,
          borderRadius: BorderRadius.circular(12),
          child: Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 8, 12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Expanded(
                      child: Text(
                        node.name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: theme.textTheme.titleSmall,
                      ),
                    ),
                    if (selected) ...<Widget>[
                      const SizedBox(width: 8),
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 2,
                        ),
                        decoration: BoxDecoration(
                          color: theme.colorScheme.primaryContainer,
                          borderRadius: BorderRadius.circular(999),
                        ),
                        child: Text(
                          strings.active,
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: theme.colorScheme.onPrimaryContainer,
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 4),
                Row(
                  children: <Widget>[
                    Chip(
                      label: Text(node.protocol.toUpperCase()),
                      visualDensity: VisualDensity.compact,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        '${node.server}:${node.port}$latencyText',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: theme.textTheme.bodySmall,
                      ),
                    ),
                    // Fixed 96dp slot (two 48dp touch targets): the
                    // probing spinner replaces the buttons without
                    // shifting the host text or card height.
                    SizedBox(
                      width: 96,
                      height: 48,
                      child: probing
                          ? Semantics(
                              liveRegion: true,
                              label: strings.testingNodes(1),
                              child: const Center(
                                child: SizedBox(
                                  width: 20,
                                  height: 20,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                  ),
                                ),
                              ),
                            )
                          : Row(
                              mainAxisAlignment: MainAxisAlignment.end,
                              children: <Widget>[
                                IconButton(
                                  tooltip: strings.tcpPing,
                                  icon: const Icon(Icons.network_ping),
                                  onPressed: onTcpPing,
                                ),
                                IconButton(
                                  tooltip: strings.realDelay,
                                  icon: const Icon(Icons.timer_outlined),
                                  onPressed: onRealDelay,
                                ),
                              ],
                            ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

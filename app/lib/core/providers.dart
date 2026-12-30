import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'async_utils.dart';
import 'clipboard_detect.dart';
import 'core_bridge.dart';
import 'database.dart';
import 'log_redact.dart';
import 'models.dart';
import 'profile_title.dart';
import 'secure_store.dart';
import 'subscription_scheduler.dart';
import '../platform/windows_system_proxy.dart';
import 'traffic.dart';

final databaseProvider = Provider<AppDatabase>((ref) => AppDatabase());
final secureStoreProvider = Provider<SecureStore>((ref) => SecureStore());
final coreBridgeProvider = Provider<CoreBridge>((ref) => createDefaultBridge());
final diagnosticsLogProvider =
    Provider<DiagnosticsLog>((ref) => DiagnosticsLog());

/// Secure-storage concurrency for bulk import/probe/delete. High enough
/// to hide per-call platform latency, low enough not to flood Windows
/// Credential Manager with hundreds of simultaneous writes.
const int secureStoreConcurrency = 8;

/// compute() entry: JSON-encodes node secrets off the UI isolate.
/// Each entry is either the full parser node Map or a raw URI string.
List<String> encodeNodeSecrets(List<Object?> entries) => entries
    .map((entry) => entry is Map ? jsonEncode(entry) : '${entry ?? ''}')
    .toList();

/// compute() entry: decodes stored node JSON documents off the UI
/// isolate. Non-JSON entries (raw URIs) yield null.
List<Map<String, dynamic>?> decodeStoredNodes(List<String> stored) =>
    stored.map((raw) {
      if (!raw.trimLeft().startsWith('{')) return null;
      try {
        final decoded = jsonDecode(raw);
        if (decoded is Map) {
          return decoded.map((k, v) => MapEntry('$k', v));
        }
      } on FormatException {
        // Keep the raw URI form.
      }
      return null;
    }).toList();

/// Whether persisted settings have finished loading. Until this is
/// true the settings state is still the built-in defaults, and the UI
/// must not present them as truth (that is how a Persian device
/// flashed English and "no node selected" on startup).
final settingsLoadedProvider = StateProvider<bool>((ref) => false);

/// Last settings load/save failure, surfaced by the app shell as a
/// snackbar instead of failing silently in the diagnostics log only.
/// Cleared by the shell after it is shown.
final settingsErrorProvider = StateProvider<String?>((ref) => null);

class SettingsNotifier extends StateNotifier<AppSettings> {
  SettingsNotifier(this._ref) : super(const AppSettings()) {
    _ready = _load();
  }

  final Ref _ref;
  late final Future<void> _ready;
  Future<void> _queue = Future<void>.value();

  /// Completes once persisted settings have been loaded (or failed).
  Future<void> get ready => _ready;

  Future<void> _load() async {
    try {
      state = await _ref.read(databaseProvider).loadSettings();
    } on Object catch (e) {
      _ref.read(diagnosticsLogProvider).add('settings load failed: $e');
      _ref.read(settingsErrorProvider.notifier).state = '$e';
    } finally {
      _ref.read(settingsLoadedProvider.notifier).state = true;
    }
  }

  /// Applies [change] to the current (loaded) settings and persists
  /// the result. Mutations are serialized and gated on the initial
  /// load: previously a tap before the load finished saved a copy of
  /// the defaults over the stored settings, and the late load then
  /// replaced the in-memory state, silently dropping the selection.
  Future<void> mutate(AppSettings Function(AppSettings current) change) {
    final run = _queue.then((_) async {
      await _ready;
      final next = change(state);
      state = next;
      try {
        await _ref.read(databaseProvider).saveSettings(next);
      } on Object catch (e) {
        _ref.read(diagnosticsLogProvider).add('settings save failed: $e');
        _ref.read(settingsErrorProvider.notifier).state = '$e';
      }
    });
    _queue = run.catchError((Object _) {});
    return run;
  }

  Future<void> update(AppSettings next) => mutate((_) => next);

  /// Persists [node] as the selected node (survives disconnect and
  /// app restart; the Profiles "Active" badge and the Home connect
  /// button both read this same selection).
  Future<void> selectNode(NodeProfile node) => mutate(
        (current) => current.copyWith(
          activeNodeId: node.id,
          activeProfileId: node.profileId,
        ),
      );
}

final settingsProvider =
    StateNotifierProvider<SettingsNotifier, AppSettings>(SettingsNotifier.new);

class LibraryState {
  const LibraryState({
    this.profiles = const <Profile>[],
    this.nodes = const <NodeProfile>[],
    this.mtproto = const <MtProtoProxy>[],
    this.loading = true,
    this.loadError,
  });

  final List<Profile> profiles;
  final List<NodeProfile> nodes;
  final List<MtProtoProxy> mtproto;
  final bool loading;

  /// Set when the library could not be read, so the UI can show an
  /// error with retry instead of a misleading "no profiles" empty
  /// state. Null on success.
  final String? loadError;

  NodeProfile? nodeById(String? id) {
    for (final node in nodes) {
      if (node.id == id) return node;
    }
    return null;
  }

  Profile? profileById(String? id) {
    for (final profile in profiles) {
      if (profile.id == id) return profile;
    }
    return null;
  }
}

/// The node the connect button acts on: the persisted selection when
/// it still exists, otherwise the first node of the selected profile,
/// otherwise the first node. Library reconciliation persists this
/// fallback, so the Home node and the Profiles "Active" badge agree.
NodeProfile? resolveSelectedNode(LibraryState library, AppSettings settings) {
  final selected = library.nodeById(settings.activeNodeId);
  if (selected != null) return selected;
  for (final node in library.nodes) {
    if (node.profileId == settings.activeProfileId) return node;
  }
  return library.nodes.isEmpty ? null : library.nodes.first;
}

class LibraryNotifier extends StateNotifier<LibraryState> {
  LibraryNotifier(this._ref) : super(const LibraryState()) {
    reload();
  }

  final Ref _ref;

  // Import/refresh/delete/reload are serialized: a reload snapshot
  // taken before an import landed used to overwrite the imported
  // nodes in UI state (Home then claimed no node was selected while
  // Profiles still showed them).
  Future<void> _queue = Future<void>.value();

  Future<T> _serialized<T>(Future<T> Function() op) {
    final run = _queue.then((_) => op());
    _queue = run.then<void>((_) {}, onError: (Object _) {});
    return run;
  }

  Future<void> reload() => _serialized(_reload);

  Future<void> _reload() async {
    try {
      final db = _ref.read(databaseProvider);
      final results = await Future.wait<Object>(<Future<Object>>[
        db.profiles(),
        db.nodes(),
        db.mtprotoProxies(),
      ]);
      state = LibraryState(
        profiles: results[0] as List<Profile>,
        nodes: results[1] as List<NodeProfile>,
        mtproto: results[2] as List<MtProtoProxy>,
        loading: false,
      );
      await _reconcileSelection();
    } on Object catch (e) {
      _ref.read(diagnosticsLogProvider).add('library load failed: $e');
      state = LibraryState(
        profiles: state.profiles,
        nodes: state.nodes,
        mtproto: state.mtproto,
        loading: false,
        loadError: '$e',
      );
    }
  }

  /// Self-heals the persisted selection after every library change:
  /// if the selected node is gone (deleted profile, stale id from an
  /// older build, first import with nothing selected) the fallback
  /// node becomes the persisted selection, so Home, the connect
  /// button and the "Active" badge always agree. With no nodes left
  /// the selection is cleared.
  Future<void> _reconcileSelection() async {
    final settingsNotifier = _ref.read(settingsProvider.notifier);
    await settingsNotifier.ready;
    final settings = _ref.read(settingsProvider);
    if (state.nodes.isEmpty) {
      if (settings.activeNodeId != null || settings.activeProfileId != null) {
        await settingsNotifier.mutate(
          (current) =>
              current.copyWith(clearActiveNode: true, clearActiveProfile: true),
        );
      }
      return;
    }
    if (state.nodeById(settings.activeNodeId) != null) return;
    final fallback = resolveSelectedNode(state, settings);
    if (fallback != null) await settingsNotifier.selectNode(fallback);
  }

  Future<int> importRaw(String raw, ImportKind kind) =>
      _serialized(() => _importRaw(raw, kind));

  Future<int> _importRaw(String raw, ImportKind kind) async {
    final bridge = _ref.read(coreBridgeProvider);
    final db = _ref.read(databaseProvider);
    final secure = _ref.read(secureStoreProvider);
    final result = await bridge.parseImport(raw);
    final now = DateTime.now().millisecondsSinceEpoch;
    final profileId = 'profile-$now';
    final title =
        resolveImportedProfileTitle(result, kind: kind, rawInput: raw);
    String? subscriptionSecretKey;
    if (kind == ImportKind.subscriptionUrl) {
      subscriptionSecretKey = SecureStore.subscriptionUrlKey(profileId);
      await secure.write(subscriptionSecretKey, raw.trim());
    }
    await db.insertProfile(
      Profile(
        id: profileId,
        title: title,
        sourceType: result.type,
        subscriptionSecretKey: subscriptionSecretKey,
        subscription: result.subscription,
        createdAtMs: now,
        updatedAtMs: now,
      ),
    );
    final count = await _storeChildren(profileId, result);
    _ref.read(diagnosticsLogProvider).add(
          'import type=${result.type} nodes=${result.nodes.length} '
          'mtproto=${result.mtproto.length}',
        );
    await _reload();
    return count;
  }

  Future<int> _storeChildren(String profileId, ImportResult result) async {
    final db = _ref.read(databaseProvider);
    final secure = _ref.read(secureStoreProvider);
    final nodeRows = <NodeProfile>[];
    final secretEntries = <Object?>[];
    final secretKeys = <String>[];
    for (var i = 0; i < result.nodes.length; i++) {
      final node = result.nodes[i];
      final nodeId = node.id.isEmpty ? '$profileId-node-$i' : node.id;
      final secretKey = SecureStore.nodeRawKey(nodeId);
      secretKeys.add(secretKey);
      // Store the full parser node JSON (credentials included) in secure
      // storage; nodes imported from Clash/sing-box JSON may have no raw
      // URI to re-parse at connect time.
      secretEntries.add(node.nodeJson.isNotEmpty ? node.nodeJson : node.raw);
      nodeRows.add(
        NodeProfile(
          id: nodeId,
          profileId: profileId,
          name: node.name.isEmpty ? node.server : node.name,
          protocol: node.protocol,
          server: node.server,
          port: node.port,
          secretKey: secretKey,
        ),
      );
    }
    final proxyRows = <MtProtoProxy>[];
    for (var i = 0; i < result.mtproto.length; i++) {
      final proxy = result.mtproto[i];
      final proxyId = proxy.id.isEmpty ? '$profileId-mt-$i' : proxy.id;
      final secretKey = SecureStore.mtprotoSecretKey(proxyId);
      secretKeys.add(secretKey);
      secretEntries.add(proxy.secret);
      proxyRows.add(
        MtProtoProxy(
          id: proxyId,
          profileId: profileId,
          name: proxy.name.isEmpty ? proxy.host : proxy.name,
          host: proxy.host,
          port: proxy.port,
          secretKey: secretKey,
        ),
      );
    }
    // Large imports: encode secrets off the UI isolate, write them with
    // bounded parallelism, then land every row in one SQLite
    // transaction. Previously this was a serial secure.write +
    // db.insert (fsync) per node on the UI isolate's event loop.
    final secrets = secretEntries.length > 32
        ? await compute(encodeNodeSecrets, secretEntries)
        : encodeNodeSecrets(secretEntries);
    await mapBounded<String, void>(
      secretKeys,
      secureStoreConcurrency,
      (key, index) => secure.write(key, secrets[index]),
    );
    await db.insertProfileChildren(nodes: nodeRows, mtproto: proxyRows);
    _ref.read(probeProvider.notifier).invalidateCache();
    return nodeRows.length + proxyRows.length;
  }

  /// Re-fetches one subscription profile through the core (which performs
  /// the HTTPS fetch and parses quota headers), replacing its nodes and
  /// quota metadata. The stored URL stays in secure storage and is never
  /// logged. On failure the previous nodes are kept.
  Future<void> refreshSubscription(Profile profile) =>
      _serialized(() => _refreshSubscription(profile));

  Future<void> _refreshSubscription(Profile profile) async {
    final secretKey = profile.subscriptionSecretKey;
    if (secretKey == null) return;
    final secure = _ref.read(secureStoreProvider);
    final url = await secure.read(secretKey);
    if (url == null || url.isEmpty) {
      throw const CoreUnavailableException(
        'subscription_url_missing',
        'Stored subscription URL is missing.',
      );
    }
    final result = await _ref.read(coreBridgeProvider).parseImport(url);
    if (result.nodes.isEmpty && result.mtproto.isEmpty) {
      throw const CoreUnavailableException(
        'subscription_empty',
        'Subscription refresh returned no nodes; keeping previous nodes.',
      );
    }
    // Node ids are positional within the profile, so a reordered
    // subscription would silently repoint the persisted selection at
    // a different node. Remember the selected node's identity and
    // re-select the matching node after the swap.
    final settings = _ref.read(settingsProvider);
    final selectedBefore = state.nodeById(settings.activeNodeId);
    final db = _ref.read(databaseProvider);
    final staleKeys = <String>[
      for (final node in state.nodes.where((n) => n.profileId == profile.id))
        node.secretKey,
      for (final proxy in state.mtproto.where((m) => m.profileId == profile.id))
        proxy.secretKey,
    ];
    await mapBounded<String, void>(
      staleKeys,
      secureStoreConcurrency,
      (key, _) => secure.delete(key),
    );
    await db.deleteProfileChildren(profile.id);
    await _storeChildren(profile.id, result);
    final title = resolveImportedProfileTitle(
      result,
      kind: ImportKind.subscriptionUrl,
      rawInput: url,
    );
    await db.updateProfileSubscription(
      profile.id,
      result.subscription ?? profile.subscription,
      DateTime.now().millisecondsSinceEpoch,
      title: title.isEmpty ? null : title,
    );
    _ref.read(diagnosticsLogProvider).add(
          'subscription refreshed profile=${profile.id} '
          'nodes=${result.nodes.length}',
        );
    if (selectedBefore != null && selectedBefore.profileId == profile.id) {
      final fresh = await db.nodes();
      NodeProfile? match;
      for (final node in fresh.where((n) => n.profileId == profile.id)) {
        if (node.name == selectedBefore.name &&
            node.server == selectedBefore.server &&
            node.port == selectedBefore.port &&
            node.protocol == selectedBefore.protocol) {
          match = node;
          break;
        }
      }
      match ??= fresh.where((n) => n.profileId == profile.id).firstOrNull;
      if (match != null) {
        await _ref.read(settingsProvider.notifier).selectNode(match);
      }
    }
    await _reload();
  }

  Future<void> refreshSubscriptionById(String profileId) async {
    final profiles = await _ref.read(databaseProvider).profiles();
    for (final profile in profiles) {
      if (profile.id == profileId) {
        await refreshSubscription(profile);
        return;
      }
    }
  }

  Future<void> deleteProfile(Profile profile) =>
      _serialized(() => _deleteProfile(profile));

  Future<void> _deleteProfile(Profile profile) async {
    final db = _ref.read(databaseProvider);
    final secure = _ref.read(secureStoreProvider);
    final keys = <String>[
      for (final node in state.nodes.where((n) => n.profileId == profile.id))
        node.secretKey,
      for (final proxy in state.mtproto.where((m) => m.profileId == profile.id))
        proxy.secretKey,
      if (profile.subscriptionSecretKey != null) profile.subscriptionSecretKey!,
    ];
    await mapBounded<String, void>(
      keys,
      secureStoreConcurrency,
      (key, _) => secure.delete(key),
    );
    await db.deleteProfile(profile.id);
    _ref.read(probeProvider.notifier).invalidateCache();
    await _reload();
  }
}

final libraryProvider =
    StateNotifierProvider<LibraryNotifier, LibraryState>(LibraryNotifier.new);

/// What the connection is doing right now, so the UI can show
/// "Finding the fastest node" / "Switching" / "Disconnecting"
/// instead of labelling every busy moment "Connecting...".
enum ConnectionPhase { idle, probing, connecting, switching, disconnecting }

/// One-shot outcome the UI announces (snackbar / semantics) once.
enum ConnectionNotice { none, connected, disconnected, cancelled }

class ConnectionState {
  const ConnectionState({
    this.running = false,
    this.busy = false,
    this.phase = ConnectionPhase.idle,
    this.activeTag,
    this.since,
    this.error,
    this.warnings = const <CoreWarning>[],
    this.pendingNodeId,
    this.pendingNodeName,
    this.lastAttemptNodeId,
    this.lastAttemptAutoPilot = false,
    this.notice = ConnectionNotice.none,
  });

  final bool running;
  final bool busy;
  final ConnectionPhase phase;
  final String? activeTag;
  final DateTime? since;
  final String? error;
  final List<CoreWarning> warnings;

  /// Node a connect/switch attempt is targeting, for progress text.
  final String? pendingNodeId;
  final String? pendingNodeName;

  /// Last attempted target, so the error banner's Retry repeats the
  /// same attempt (same node, or Auto-Pilot) instead of guessing.
  final String? lastAttemptNodeId;
  final bool lastAttemptAutoPilot;
  final ConnectionNotice notice;

  bool get canCancel => busy && phase != ConnectionPhase.disconnecting;

  ConnectionState copyWith({
    bool? running,
    bool? busy,
    ConnectionPhase? phase,
    String? activeTag,
    DateTime? since,
    String? error,
    List<CoreWarning>? warnings,
    String? pendingNodeId,
    String? pendingNodeName,
    String? lastAttemptNodeId,
    bool? lastAttemptAutoPilot,
    ConnectionNotice? notice,
    bool clearError = false,
    bool clearSince = false,
    bool clearPending = false,
  }) {
    return ConnectionState(
      running: running ?? this.running,
      busy: busy ?? this.busy,
      phase: phase ?? this.phase,
      activeTag: activeTag ?? this.activeTag,
      since: clearSince ? null : (since ?? this.since),
      error: clearError ? null : (error ?? this.error),
      warnings: warnings ?? this.warnings,
      pendingNodeId:
          clearPending ? null : (pendingNodeId ?? this.pendingNodeId),
      pendingNodeName:
          clearPending ? null : (pendingNodeName ?? this.pendingNodeName),
      lastAttemptNodeId: lastAttemptNodeId ?? this.lastAttemptNodeId,
      lastAttemptAutoPilot: lastAttemptAutoPilot ?? this.lastAttemptAutoPilot,
      notice: notice ?? this.notice,
    );
  }
}

class ConnectionNotifier extends StateNotifier<ConnectionState> {
  ConnectionNotifier(this._ref) : super(const ConnectionState());

  final Ref _ref;
  final SessionTrafficTracker _traffic = SessionTrafficTracker();

  /// Bumped by [cancelConnection]. An in-flight attempt checks it
  /// after every await; a stale attempt stops the engine it just
  /// started (or never starts it) instead of connecting anyway.
  /// The native call itself cannot be aborted, so cancellation
  /// takes effect at the next checkpoint.
  int _generation = 0;

  /// Serializes connect / Auto-Pilot / disconnect bodies. Cancel
  /// returns the UI to idle immediately, but the native call may
  /// still be in flight; the next attempt queues behind it instead
  /// of racing two engine starts.
  Future<void> _tail = Future<void>.value();

  Future<void> _enqueue(Future<void> Function() op) {
    final run = _tail.then((_) => op());
    _tail = run.catchError((Object _) {});
    return run;
  }

  /// After a cancelled attempt stopped (or started then stopped)
  /// the engine, reflect that without clobbering a newer attempt
  /// that was queued behind it.
  void _finishCancelled() {
    state = state.copyWith(
      running: false,
      clearSince: true,
      busy: state.busy,
      phase: state.busy ? state.phase : ConnectionPhase.idle,
      clearPending: !state.busy,
    );
  }

  SessionTrafficTracker get trafficTracker => _traffic;

  /// Builds core `configbuilder.Settings` JSON (snake_case, as documented
  /// in core/configbuilder). The selected node's full parser JSON is
  /// obtained by re-parsing its stored raw config through the core, so no
  /// protocol fields are lost between import and connect.
  Future<Map<String, dynamic>> _settingsJson(
    AppSettings settings,
    NodeProfile node,
    String raw,
  ) async {
    final bridge = _ref.read(coreBridgeProvider);
    Map<String, dynamic> nodeJson = <String, dynamic>{};
    if (raw.trimLeft().startsWith('{')) {
      try {
        final decoded = jsonDecode(raw);
        if (decoded is Map) {
          nodeJson = decoded.map((k, v) => MapEntry('$k', v));
        }
      } on FormatException {
        nodeJson = <String, dynamic>{};
      }
    }
    if (nodeJson.isEmpty) {
      try {
        final parsed = await bridge.parseImport(raw);
        nodeJson = parsed.nodes.isNotEmpty
            ? parsed.nodes.first.nodeJson
            : <String, dynamic>{};
      } on Object {
        nodeJson = <String, dynamic>{};
      }
    }
    if (nodeJson.isEmpty) {
      nodeJson = <String, dynamic>{
        'name': node.name,
        'protocol': node.protocol,
        'server': node.server,
        'port': node.port,
        'raw': raw,
      };
    }
    final routing = switch (settings.routingPreset) {
      RoutingPreset.global => <String, dynamic>{},
      RoutingPreset.bypassIran => <String, dynamic>{
          'bypass_iran': true,
          'bypass_private': true,
        },
      RoutingPreset.bypassLan => <String, dynamic>{'bypass_private': true},
      RoutingPreset.adBlock => <String, dynamic>{
          'adblock': true,
          'bypass_private': true,
        },
      // Smart Routing: local/Iranian traffic direct, ads blocked,
      // everything else through the tunnel.
      RoutingPreset.smart => <String, dynamic>{
          'bypass_iran': true,
          'bypass_private': true,
          'adblock': true,
        },
    };
    routing['direct_domains'] = settings.customDirectDomains;
    routing['proxy_domains'] = settings.customProxyDomains;
    routing['block_domains'] = settings.customBlockDomains;

    var warp = <String, dynamic>{'enabled': false};
    if (settings.warpEnabled) {
      final accountJson =
          await _ref.read(secureStoreProvider).read(SecureStore.warpAccountKey);
      if (accountJson != null && accountJson.isNotEmpty) {
        try {
          final account = jsonDecode(accountJson) as Map<String, dynamic>;
          warp = <String, dynamic>{
            'enabled': true,
            'mode': settings.warpMode == WarpMode.all ? 'all' : 'smart',
            'private_key': account['private_key'] ?? '',
            'addresses': account['addresses'] ?? <String>[],
            'peer_public_key': account['peer_public_key'] ?? '',
            'endpoint': account['endpoint'] ?? '',
            'reserved': account['reserved'] ?? <int>[],
            'mtu': 1280,
            'custom_domains': settings.warpDomains,
          };
        } on FormatException {
          warp = <String, dynamic>{'enabled': false};
        }
      }
    }

    // Auto Failover: hand the core every node from the same profile
    // (falling back to the whole library) and let sing-box urltest
    // move traffic to the next fastest node when the active one
    // drops, instead of a single-node config that dies with its node.
    final nodesJson = <Map<String, dynamic>>[nodeJson];
    if (settings.autoFailover) {
      final library = _ref.read(libraryProvider);
      var siblings = library.nodes
          .where((n) => n.profileId == node.profileId && n.id != node.id)
          .toList();
      if (siblings.isEmpty) {
        siblings = library.nodes.where((n) => n.id != node.id).toList();
      }
      // Cap the group so huge subscriptions stay light; urltest
      // probes every member on each interval.
      for (final sibling in siblings.take(24)) {
        final siblingRaw =
            await _ref.read(secureStoreProvider).read(sibling.secretKey) ?? '';
        if (siblingRaw.isEmpty) continue;
        try {
          final parsed = await bridge.parseImport(siblingRaw);
          if (parsed.nodes.isNotEmpty) {
            nodesJson.add(parsed.nodes.first.nodeJson);
          }
        } on Object {
          // A broken sibling must not block connecting.
        }
      }
    }

    return <String, dynamic>{
      'mode': (settings.autoPilot || settings.autoFailover)
          ? 'autopilot'
          : 'manual',
      'nodes': nodesJson,
      if (settings.autoFailover) 'urltest_interval': '30s',
      if (settings.autoFailover) 'urltest_tolerance': 50,
      'selected': node.name,
      'platform': Platform.operatingSystem,
      'gaming': settings.gamingEnabled,
      'kill_switch': settings.killSwitch,
      'routing': routing,
      'warp': warp,
      'split_tunnel': <String, dynamic>{
        if (Platform.isAndroid)
          'exclude_packages': settings.splitTunnelApps
        else
          'exclude_processes': settings.splitTunnelApps,
      },
      'tun': <String, dynamic>{
        'mtu': settings.gamingEnabled ? 1280 : 1500,
      },
    };
  }

  Future<void> connect(NodeProfile node) async {
    if (state.busy) return;
    final generation = _generation;
    // Show progress immediately even if a cancelled attempt's
    // native call is still draining ahead of this one in the queue.
    state = state.copyWith(
      busy: true,
      phase: state.running
          ? ConnectionPhase.switching
          : ConnectionPhase.connecting,
      clearError: true,
      pendingNodeId: node.id,
      pendingNodeName: node.name,
      lastAttemptNodeId: node.id,
      lastAttemptAutoPilot: false,
      notice: ConnectionNotice.none,
    );
    await _enqueue(
      () => _connect(node, autoPilot: false, generation: generation),
    );
  }

  /// Cancels an in-flight connect / switch / Auto-Pilot probe.
  /// Disconnect is not cancellable: stopping the engine must finish.
  void cancelConnection() {
    if (!state.canCancel) return;
    _generation++;
    state = state.copyWith(
      busy: false,
      phase: ConnectionPhase.idle,
      clearError: true,
      clearPending: true,
      notice: ConnectionNotice.cancelled,
    );
    _ref.read(diagnosticsLogProvider).add('connection cancelled by user');
  }

  /// Repeats the last failed attempt (same node or Auto-Pilot).
  Future<void> retryLast() async {
    if (state.busy) return;
    if (state.lastAttemptAutoPilot) {
      await autoPilotConnect();
      return;
    }
    final node = _ref.read(libraryProvider).nodeById(state.lastAttemptNodeId);
    if (node == null) {
      state = state.copyWith(error: 'no_nodes');
      return;
    }
    await connect(node);
  }

  Future<void> _connect(
    NodeProfile node, {
    required bool autoPilot,
    required int generation,
  }) async {
    if (generation != _generation) return;
    final wasRunning = state.running;
    state = state.copyWith(
      busy: true,
      phase:
          wasRunning ? ConnectionPhase.switching : ConnectionPhase.connecting,
      clearError: true,
      pendingNodeId: node.id,
      pendingNodeName: node.name,
      lastAttemptNodeId: node.id,
      lastAttemptAutoPilot: autoPilot,
      notice: ConnectionNotice.none,
    );
    final log = _ref.read(diagnosticsLogProvider);
    final total = Stopwatch()..start();
    var step = 'settings';
    var stepWatch = Stopwatch()..start();
    void logStep(String name) {
      log.add('connect step=$name +${stepWatch.elapsedMilliseconds}ms '
          '(total ${total.elapsedMilliseconds}ms)');
      step = name;
      stepWatch = Stopwatch()..start();
    }

    var stoppedOldEngine = false;
    var startedEngine = false;
    try {
      log.add('connect start tag=${node.tag} protocol=${node.protocol}');
      final settings = _ref.read(settingsProvider);
      final raw =
          await _ref.read(secureStoreProvider).read(node.secretKey) ?? '';
      final bridge = _ref.read(coreBridgeProvider);
      logStep('build_config');
      // Bounded steps: a wedged core call must surface as a
      // structured timeout naming the step, never an endless
      // spinner. Start gets the longest budget (rule-set download
      // through the proxy; native layers bound it at 60-70s).
      final built = await bridge
          .buildConfig(await _settingsJson(settings, node, raw))
          .timeout(
            const Duration(seconds: 30),
            onTimeout: () => throw const CoreUnavailableException(
              'build_config_timeout',
              'Building the core config timed out after 30s.',
            ),
          );
      for (final warning in built.warnings) {
        log.add('build warning ${warning.code}: ${warning.message}');
      }
      if (generation != _generation) return;
      if (state.running) {
        // The running engine's selector only contains the previous config's
        // nodes, so switching profiles is a flush + restart, not a bare
        // selector switch.
        logStep('stop_previous');
        await _flushSessionTraffic();
        await bridge.stop().timeout(
              const Duration(seconds: 20),
              onTimeout: () => throw const CoreUnavailableException(
                'core_stop_timeout',
                'Stopping the previous core timed out after 20s.',
              ),
            );
        stoppedOldEngine = true;
        _traffic.end();
        if (generation != _generation) {
          _finishCancelled();
          return;
        }
      }
      logStep('core_start');
      final diagnostics = await bridge.start(built.config).timeout(
        const Duration(seconds: 80),
        onTimeout: () async {
          try {
            await bridge.stop().timeout(const Duration(seconds: 15));
          } on Object {}
          throw const CoreUnavailableException(
            'connect_timeout',
            'Connect timed out after 80s at the core_start step; '
                'the tunnel was torn down. See Diagnostics.',
          );
        },
      );
      startedEngine = true;
      logStep('started');
      if (diagnostics != null && diagnostics.isNotEmpty) {
        log.add('connect diagnostics: $diagnostics');
      }
      if (generation != _generation) {
        await bridge.stop();
        _traffic.end();
        _finishCancelled();
        return;
      }
      _traffic.begin();
      // The node we actually connected to becomes the persisted
      // selection (covers tray/quick-switcher/Auto-Pilot paths), so
      // disconnect and restart keep showing and reusing it. A persist
      // failure must not report a live connection as failed.
      try {
        await _ref.read(settingsProvider.notifier).selectNode(node);
      } on Object catch (e) {
        log.add('selection persist failed: $e');
      }
      if (generation != _generation) {
        await bridge.stop();
        _traffic.end();
        _finishCancelled();
        return;
      }
      state = ConnectionState(
        running: true,
        activeTag: built.activeTag ?? node.tag,
        since: DateTime.now(),
        warnings: built.warnings,
        // Kept so the "Connected to X" notice names the node that
        // actually connected (Auto-Pilot may have changed selection).
        pendingNodeId: node.id,
        pendingNodeName: node.name,
        lastAttemptNodeId: node.id,
        lastAttemptAutoPilot: autoPilot,
        notice: ConnectionNotice.connected,
      );
      log.add('connected tag=${node.tag} protocol=${node.protocol} '
          'total=${total.elapsedMilliseconds}ms');
      await _applyWindowsSystemProxy();
    } on CoreUnavailableException catch (e) {
      if (generation != _generation) return;
      state = state.copyWith(
        running: wasRunning && !stoppedOldEngine && !startedEngine,
        busy: false,
        phase: ConnectionPhase.idle,
        error: '${e.code}: ${e.message}',
        clearPending: true,
        clearSince: stoppedOldEngine,
      );
      log.add('connect failed step=$step '
          '+${stepWatch.elapsedMilliseconds}ms '
          'code=${e.code}: ${e.message}');
      if (e.diagnostics != null && e.diagnostics!.isNotEmpty) {
        log.add('connect diagnostics: ${e.diagnostics}');
      }
    } on Object catch (e) {
      if (generation != _generation) return;
      state = state.copyWith(
        running: wasRunning && !stoppedOldEngine && !startedEngine,
        busy: false,
        phase: ConnectionPhase.idle,
        error: '$e',
        clearPending: true,
        clearSince: stoppedOldEngine,
      );
      log.add('connect failed step=$step '
          '+${stepWatch.elapsedMilliseconds}ms: $e');
    }
  }

  /// Flushes the session's unflushed bytes into `usage_daily`. Safe to call
  /// repeatedly: the tracker only writes each byte once.
  Future<void> _flushSessionTraffic() async {
    try {
      final stats = await _ref.read(coreBridgeProvider).stats();
      _traffic.observe(stats.upTotal, stats.downTotal);
    } on Object {
      // Core already stopped/unavailable: flush whatever was last observed.
    }
    final flushed = await _traffic.flush(
      dayKey(DateTime.now()),
      _ref.read(databaseProvider).addUsage,
    );
    if (flushed.upBytes > 0 || flushed.downBytes > 0) {
      _ref.read(diagnosticsLogProvider).add(
            'session traffic flushed up=${flushed.upBytes} '
            'down=${flushed.downBytes}',
          );
      _ref.invalidate(usageProvider);
    }
  }

  final WindowsSystemProxy _windowsProxy = WindowsSystemProxy();

  /// Windows fallback: while connected, point the per-user system
  /// proxy at the core's mixed inbound (127.0.0.1:2080) so apps that
  /// honour it are covered even when TUN elevation is unavailable.
  /// Previous proxy values are restored on disconnect.
  Future<void> _applyWindowsSystemProxy() async {
    if (!Platform.isWindows) return;
    if (!_ref.read(settingsProvider).windowsSystemProxy) return;
    try {
      await _windowsProxy.enable(host: '127.0.0.1', port: 2080);
      _ref.read(diagnosticsLogProvider).add('windows system proxy enabled');
    } on Object catch (e) {
      _ref.read(diagnosticsLogProvider).add('windows system proxy failed: $e');
    }
  }

  Future<void> _clearWindowsSystemProxy() async {
    if (!Platform.isWindows || !_windowsProxy.isEnabledByUs) return;
    try {
      await _windowsProxy.disable();
      _ref.read(diagnosticsLogProvider).add('windows system proxy restored');
    } on Object catch (e) {
      _ref
          .read(diagnosticsLogProvider)
          .add('windows system proxy restore failed: $e');
    }
  }

  Future<void> disconnect() async {
    if (state.busy) return;
    state = state.copyWith(
      busy: true,
      phase: ConnectionPhase.disconnecting,
      clearError: true,
      notice: ConnectionNotice.none,
    );
    await _enqueue(_disconnectBody);
  }

  Future<void> _disconnectBody() async {
    state = state.copyWith(
      busy: true,
      phase: ConnectionPhase.disconnecting,
      clearError: true,
      notice: ConnectionNotice.none,
    );
    Object? failure;
    await _clearWindowsSystemProxy();
    try {
      await _ref.read(coreBridgeProvider).stop();
    } on Object catch (e) {
      failure = e;
    }
    // Flush even if stop failed: the tracker advances its baseline, so
    // these bytes cannot be double-counted by a later disconnect.
    try {
      await _flushSessionTraffic();
    } on Object catch (e) {
      failure ??= e;
      _ref.read(diagnosticsLogProvider).add('traffic flush failed: $e');
    }
    _traffic.end();
    if (failure == null) {
      state = ConnectionState(
        lastAttemptNodeId: state.lastAttemptNodeId,
        lastAttemptAutoPilot: state.lastAttemptAutoPilot,
        notice: ConnectionNotice.disconnected,
      );
      _ref.read(diagnosticsLogProvider).add('disconnected');
    } else {
      state = state.copyWith(
        busy: false,
        phase: ConnectionPhase.idle,
        error: '$failure',
      );
      _ref.read(diagnosticsLogProvider).add('disconnect failed: $failure');
    }
  }

  Future<void> autoPilotConnect() async {
    if (state.busy) return;
    final library = _ref.read(libraryProvider);
    if (library.nodes.isEmpty) {
      // Surfaced as a localized error by the UI ('no_nodes' code),
      // never a silent no-op.
      state = state.copyWith(
        error: 'no_nodes',
        lastAttemptAutoPilot: true,
        notice: ConnectionNotice.none,
      );
      return;
    }
    final generation = _generation;
    state = state.copyWith(
      busy: true,
      phase: ConnectionPhase.probing,
      clearError: true,
      lastAttemptAutoPilot: true,
      notice: ConnectionNotice.none,
    );
    await _enqueue(() async {
      if (generation != _generation) return;
      final results = await _ref
          .read(probeProvider.notifier)
          .probeNodes(library.nodes, ProbeKind.real);
      if (generation != _generation) return;
      ProbeResult? best;
      for (final result in results) {
        if (!result.ok) continue;
        if (best == null || result.ms! < best.ms!) best = result;
      }
      final node = library.nodeById(best?.id) ?? library.nodes.first;
      await _connect(node, autoPilot: true, generation: generation);
    });
  }
}

final connectionProvider =
    StateNotifierProvider<ConnectionNotifier, ConnectionState>(
  ConnectionNotifier.new,
);

/// Polls core traffic stats once a second, but only while connected
/// and never with overlapping calls. The old periodic+asyncMap version
/// polled even while disconnected and queued a call every second
/// behind long core operations (probe/subscription fetch share the
/// native single-thread executor), so readings arrived stale or not
/// at all and the UI sat at 0 B/s. A failed/timed-out poll yields
/// `available: false` instead of fake zeros.
final statsProvider = StreamProvider<CoreStats>((ref) async* {
  final running = ref.watch(
    connectionProvider.select((connection) => connection.running),
  );
  if (!running) {
    yield const CoreStats();
    return;
  }
  final bridge = ref.watch(coreBridgeProvider);
  while (true) {
    try {
      final stats = await bridge.stats().timeout(const Duration(seconds: 2));
      ref
          .read(connectionProvider.notifier)
          .trafficTracker
          .observe(stats.upTotal, stats.downTotal);
      yield stats;
    } on Object {
      yield const CoreStats(available: false);
    }
    await Future<void>.delayed(const Duration(seconds: 1));
  }
});

/// Subscription auto-update scheduler, armed from the stored interval and
/// re-armed whenever the setting changes. Watched once from the app shell
/// so it lives for the whole session.
final subscriptionSchedulerProvider = Provider<SubscriptionScheduler>((ref) {
  final scheduler = SubscriptionScheduler(
    loadItems: () async {
      final profiles = await ref.read(databaseProvider).profiles();
      return profiles
          .where((profile) => profile.isSubscription)
          .map(
            (profile) => SubscriptionScheduleItem(
              profileId: profile.id,
              lastUpdatedMs: profile.lastUpdatedMs,
              updateIntervalHours: profile.subscription?.updateIntervalHours,
            ),
          )
          .toList();
    },
    refresh: (profileId) =>
        ref.read(libraryProvider.notifier).refreshSubscriptionById(profileId),
    onError: (error) => ref
        .read(diagnosticsLogProvider)
        .add('subscription auto-update failed: $error'),
  );
  ref.listen<int>(
    settingsProvider.select((settings) => settings.subscriptionUpdateHours),
    (previous, next) {
      if (previous != next) {
        unawaited(scheduler.reschedule(Duration(hours: next)));
      }
    },
  );
  ref.onDispose(scheduler.stop);
  unawaited(
    scheduler.start(
      Duration(hours: ref.read(settingsProvider).subscriptionUpdateHours),
    ),
  );
  return scheduler;
});

/// Traffic usage. Errors propagate so the Stats card can show an
/// error with retry instead of fake all-zero usage.
final usageProvider = FutureProvider<List<UsageDay>>((ref) {
  return ref.watch(databaseProvider).usageDays();
});

class ProbeState {
  const ProbeState({
    this.results = const <String, ProbeResult>{},
    this.probingIds = const <String>{},
  });

  final Map<String, ProbeResult> results;

  /// Nodes with a probe currently in flight, so the UI can show
  /// progress instead of leaving the previous result (or nothing)
  /// on screen for the whole real-delay test.
  final Set<String> probingIds;

  ProbeResult? operator [](String id) => results[id];
  bool isProbing(String id) => probingIds.contains(id);

  /// Nodes with a probe in flight; drives the batch progress banner.
  int get probingCount => probingIds.length;
  bool get anyProbing => probingIds.isNotEmpty;
}

class ProbeNotifier extends StateNotifier<ProbeState> {
  ProbeNotifier(this._ref) : super(const ProbeState());

  final Ref _ref;

  /// Prepared probe payloads keyed by node identity. Re-probing (the
  /// common "ping all again" flow) previously re-read every secret
  /// from secure storage and re-decoded every node JSON on the UI
  /// isolate before the first packet was sent. Invalidated whenever
  /// the library stores/deletes children, because subscription refresh
  /// reuses positional node ids for different credentials.
  final Map<String, Map<String, dynamic>> _payloadCache =
      <String, Map<String, dynamic>>{};

  void invalidateCache() => _payloadCache.clear();

  String _cacheKey(NodeProfile node) =>
      '${node.id}|${node.secretKey}|${node.server}|${node.port}|'
      '${node.protocol}|${node.name}';

  Future<List<Map<String, dynamic>>> _prepare(
    List<NodeProfile> nodes,
  ) async {
    final secure = _ref.read(secureStoreProvider);
    final payload = List<Map<String, dynamic>?>.filled(nodes.length, null);
    final misses = <int>[];
    for (var i = 0; i < nodes.length; i++) {
      final cached = _payloadCache[_cacheKey(nodes[i])];
      if (cached != null) {
        payload[i] = cached;
      } else {
        misses.add(i);
      }
    }
    if (misses.isNotEmpty) {
      final stored = await mapBounded<int, String>(
        misses,
        secureStoreConcurrency,
        (index, _) async => await secure.read(nodes[index].secretKey) ?? '',
      );
      final totalChars = stored.fold<int>(0, (sum, raw) => sum + raw.length);
      final decoded = (misses.length > 16 || totalChars > 65536)
          ? await compute(decodeStoredNodes, stored)
          : decodeStoredNodes(stored);
      for (var j = 0; j < misses.length; j++) {
        final node = nodes[misses[j]];
        final entry = <String, dynamic>{
          'id': node.id,
          'name': node.name,
          'protocol': node.protocol,
          'server': node.server,
          'port': node.port,
          'raw': stored[j],
        };
        final nodeJson = decoded[j];
        if (nodeJson != null) {
          entry.addAll(nodeJson);
          entry['id'] = node.id;
        }
        _payloadCache[_cacheKey(node)] = entry;
        payload[misses[j]] = entry;
      }
    }
    return payload.cast<Map<String, dynamic>>();
  }

  Future<List<ProbeResult>> probeNodes(
    List<NodeProfile> nodes,
    ProbeKind kind,
  ) async {
    final payload = await _prepare(nodes);
    return _run(payload, kind);
  }

  Future<List<ProbeResult>> probeMtProto(List<MtProtoProxy> proxies) async {
    final payload = proxies
        .map(
          (proxy) => <String, dynamic>{
            'id': proxy.id,
            'protocol': 'mtproto',
            'server': proxy.host,
            'port': proxy.port,
          },
        )
        .toList();
    return _run(payload, ProbeKind.tcp);
  }

  Future<List<ProbeResult>> _run(
    List<Map<String, dynamic>> payload,
    ProbeKind kind,
  ) async {
    final ids = payload.map((node) => '${node['id']}').toSet();
    state = ProbeState(
      results: state.results,
      probingIds: <String>{...state.probingIds, ...ids},
    );
    void applyChunk(List<ProbeResult> chunk) {
      state = ProbeState(
        results: <String, ProbeResult>{
          ...state.results,
          for (final result in chunk) result.id: result,
        },
        probingIds: state.probingIds.difference(
          chunk.map((result) => result.id).toSet(),
        ),
      );
    }

    try {
      final bridge = _ref.read(coreBridgeProvider);
      final List<ProbeResult> results;
      if (bridge is ChunkedProbeBridge) {
        // Desktop: results land chunk by chunk; the list fills in
        // progressively instead of after the slowest node.
        results = await (bridge as ChunkedProbeBridge).probeChunked(
          payload,
          kind,
          onProgress: applyChunk,
        );
      } else {
        results = await bridge.probe(payload, kind);
        applyChunk(results);
      }
      // Any id the core did not report on stops showing as probing.
      state = ProbeState(
        results: state.results,
        probingIds: state.probingIds.difference(ids),
      );
      return results;
    } on Object catch (e) {
      _ref.read(diagnosticsLogProvider).add('probe ${kind.name} failed: $e');
      final failed = payload
          .map(
            (node) => ProbeResult(id: '${node['id']}', error: '$e'),
          )
          .toList();
      state = ProbeState(
        results: <String, ProbeResult>{
          ...state.results,
          for (final result in failed) result.id: result,
        },
        probingIds: state.probingIds.difference(ids),
      );
      return failed;
    }
  }
}

final probeProvider =
    StateNotifierProvider<ProbeNotifier, ProbeState>(ProbeNotifier.new);

String encodeSettingsForLog(AppSettings settings) =>
    redactSecrets(jsonEncode(settings.toJson()));

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/dns_leak.dart';
import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/secure_store.dart';
import '../../design/liquid_glass.dart';
import '../../l10n/app_strings.dart';
import 'package:url_launcher/url_launcher.dart';

import '../shared/state_views.dart';

class SettingsScreen extends ConsumerStatefulWidget {
  const SettingsScreen({super.key});

  @override
  ConsumerState<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends ConsumerState<SettingsScreen> {
  final _directController = TextEditingController();
  final _proxyController = TextEditingController();
  final _blockController = TextEditingController();
  final _warpDomainsController = TextEditingController();
  final _splitController = TextEditingController();
  bool _controllersSeeded = false;
  bool _warpRegistering = false;
  bool _dnsLeakRunning = false;
  DnsLeakResult? _dnsLeakResult;
  bool _dnsLeakFailed = false;
  double? _jitterDraft;
  double? _updateHoursDraft;
  final Map<String, Timer> _debounceTimers = <String, Timer>{};
  final Map<String, void Function()> _pendingSaves =
      <String, void Function()>{};

  @override
  void dispose() {
    // Flush debounced domain-rule saves instead of dropping the
    // last keystrokes when the user leaves the tab quickly. The
    // notifier outlives this widget, so the captured closures are
    // still valid here.
    for (final timer in _debounceTimers.values) {
      timer.cancel();
    }
    for (final save in _pendingSaves.values) {
      save();
    }
    _directController.dispose();
    _proxyController.dispose();
    _blockController.dispose();
    _warpDomainsController.dispose();
    _splitController.dispose();
    super.dispose();
  }

  /// Domain fields used to persist on every keystroke (a DB write
  /// and a full settings rebuild per character). Debounce to one
  /// save after typing pauses; dispose flushes anything pending.
  void _saveDebounced(
    String key,
    AppSettings Function(AppSettings current) change,
  ) {
    // Capture the notifier now: dispose-time flush must not use ref.
    final notifier = ref.read(settingsProvider.notifier);
    _pendingSaves[key] = () => notifier.mutate(change);
    _debounceTimers[key]?.cancel();
    _debounceTimers[key] = Timer(const Duration(milliseconds: 600), () {
      _pendingSaves.remove(key)?.call();
    });
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(message)));
  }

  List<String> _lines(String text) => text
      .split(RegExp(r'\r?\n'))
      .map((l) => l.trim())
      .where((l) => l.isNotEmpty)
      .toList();

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);
    final settings = ref.watch(settingsProvider);
    final settingsLoaded = ref.watch(settingsLoadedProvider);
    if (!settingsLoaded) {
      // Seeding the text controllers from pre-load defaults meant
      // stored custom rules never appeared (and the first edit
      // overwrote them). Wait for the real settings.
      return Scaffold(
        appBar: AppBar(title: Text(strings.settings)),
        body: LoadingState(label: strings.loading),
      );
    }
    if (!_controllersSeeded) {
      _controllersSeeded = true;
      _directController.text = settings.customDirectDomains.join('\n');
      _proxyController.text = settings.customProxyDomains.join('\n');
      _blockController.text = settings.customBlockDomains.join('\n');
      _warpDomainsController.text = settings.warpDomains.join('\n');
    }

    void save(AppSettings Function(AppSettings current) change) =>
        ref.read(settingsProvider.notifier).mutate(change);

    return Scaffold(
      appBar: AppBar(title: Text(strings.settings)),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: <Widget>[
          _SectionTitle(strings.routing),
          Wrap(
            spacing: 8,
            children: <Widget>[
              for (final preset in RoutingPreset.values)
                ChoiceChip(
                  label: Text(_presetLabel(preset, strings)),
                  selected: settings.routingPreset == preset,
                  onSelected: (_) =>
                      save((s) => s.copyWith(routingPreset: preset)),
                ),
            ],
          ),
          const SizedBox(height: 16),
          _SectionTitle(strings.customRules),
          _DomainField(
            controller: _directController,
            label: strings.customDirectDomains,
            hint: strings.onePerLine,
            onChanged: (text) => _saveDebounced(
              'direct',
              (s) => s.copyWith(customDirectDomains: _lines(text)),
            ),
          ),
          _DomainField(
            controller: _proxyController,
            label: strings.customProxyDomains,
            hint: strings.onePerLine,
            onChanged: (text) => _saveDebounced(
              'proxy',
              (s) => s.copyWith(customProxyDomains: _lines(text)),
            ),
          ),
          _DomainField(
            controller: _blockController,
            label: strings.customBlockDomains,
            hint: strings.onePerLine,
            onChanged: (text) => _saveDebounced(
              'block',
              (s) => s.copyWith(customBlockDomains: _lines(text)),
            ),
          ),
          const SizedBox(height: 8),
          _SectionTitle(strings.splitTunneling),
          Text(strings.splitTunnelingHint),
          const SizedBox(height: 8),
          Row(
            children: <Widget>[
              Expanded(
                child: TextField(
                  controller: _splitController,
                  textInputAction: TextInputAction.done,
                  onSubmitted: (_) => _addSplitApp(settings, strings),
                  decoration: InputDecoration(
                    labelText: strings.addAppOrProcess,
                    border: const OutlineInputBorder(),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton(
                onPressed: () => _addSplitApp(settings, strings),
                child: Text(strings.add),
              ),
            ],
          ),
          if (settings.splitTunnelApps.isEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text(
                strings.splitTunnelEmpty,
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ),
          Wrap(
            spacing: 8,
            children: <Widget>[
              for (final app in settings.splitTunnelApps)
                InputChip(
                  label: Text(app),
                  onDeleted: () => save(
                    (s) => s.copyWith(
                      splitTunnelApps:
                          s.splitTunnelApps.where((a) => a != app).toList(),
                    ),
                  ),
                ),
            ],
          ),
          const Divider(height: 32),
          _SectionTitle(strings.warp),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(strings.warp),
            subtitle: Text(strings.warpHint),
            value: settings.warpEnabled,
            onChanged: (value) => save((s) => s.copyWith(warpEnabled: value)),
          ),
          Text(strings.warpMode),
          const SizedBox(height: 8),
          SegmentedButton<WarpMode>(
            segments: <ButtonSegment<WarpMode>>[
              ButtonSegment<WarpMode>(
                value: WarpMode.all,
                label: Text(strings.warpAll),
              ),
              ButtonSegment<WarpMode>(
                value: WarpMode.sensitive,
                label: Text(strings.warpSensitive),
              ),
            ],
            selected: <WarpMode>{settings.warpMode},
            onSelectionChanged: (selection) =>
                save((s) => s.copyWith(warpMode: selection.first)),
          ),
          const SizedBox(height: 12),
          _DomainField(
            controller: _warpDomainsController,
            label: strings.warpCustomDomains,
            hint: strings.onePerLine,
            onChanged: (text) => _saveDebounced(
              'warpDomains',
              (s) => s.copyWith(warpDomains: _lines(text)),
            ),
          ),
          Row(
            children: <Widget>[
              FilledButton.tonalIcon(
                onPressed:
                    _warpRegistering ? null : () => _registerWarp(settings),
                icon: _warpRegistering
                    ? const SizedBox(
                        width: 18,
                        height: 18,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.cloud_outlined),
                label: Text(
                  _warpRegistering
                      ? strings.warpRegistering
                      : strings.warpAutoRegister,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  '${strings.warpStatus}: '
                  '${settings.warpRegistered ? strings.warpRegistered : strings.warpNotRegistered}',
                ),
              ),
            ],
          ),
          const Divider(height: 32),
          _SectionTitle(strings.gaming),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(strings.gaming),
            subtitle: Text(strings.gamingHint),
            value: settings.gamingEnabled,
            onChanged: (value) => save((s) => s.copyWith(gamingEnabled: value)),
          ),
          if (settings.gamingEnabled) Text(strings.gamingBatteryNote),
          const SizedBox(height: 8),
          Text(
            '${strings.jitterLock}: '
            '${(_jitterDraft ?? settings.jitterThresholdMs).round()} '
            '${strings.ms}',
          ),
          Text(strings.jitterLockHint),
          Slider(
            value: _jitterDraft ?? settings.jitterThresholdMs.toDouble(),
            min: 5,
            max: 200,
            divisions: 39,
            label: '${(_jitterDraft ?? settings.jitterThresholdMs).round()} '
                '${strings.ms}',
            // Local draft while dragging; persist once on release
            // instead of a DB write per slider tick.
            onChanged: (value) => setState(() => _jitterDraft = value),
            onChangeEnd: (value) {
              save((s) => s.copyWith(jitterThresholdMs: value.round()));
              setState(() => _jitterDraft = null);
            },
          ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(strings.aggressiveKeepalive),
            value: settings.aggressiveKeepalive,
            onChanged: (value) =>
                save((s) => s.copyWith(aggressiveKeepalive: value)),
          ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(strings.gameAppsOnly),
            subtitle: Text(strings.gameAppsOnlyHint),
            value: settings.gameAppsOnly,
            onChanged: (value) => save((s) => s.copyWith(gameAppsOnly: value)),
          ),
          const Divider(height: 32),
          _SectionTitle(strings.appSection),
          Text(strings.language),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              ChoiceChip(
                label: Text(strings.systemLanguage),
                selected: settings.localeChoice == 'system',
                onSelected: (_) =>
                    save((s) => s.copyWith(localeChoice: 'system')),
              ),
              for (final entry in AppStrings.languageNames.entries)
                ChoiceChip(
                  label: Text(entry.value),
                  selected: settings.localeChoice == entry.key,
                  onSelected: (_) =>
                      save((s) => s.copyWith(localeChoice: entry.key)),
                ),
            ],
          ),
          const SizedBox(height: 16),
          Text(strings.theme),
          const SizedBox(height: 8),
          Wrap(
            spacing: 10,
            runSpacing: 10,
            children: <Widget>[
              _ThemeSwatch(
                label: strings.themeSystem,
                colors: const <Color>[Color(0xFF0E7C86), Color(0xFFF7EAD2)],
                selected: settings.themeMode == 'system',
                onTap: () => save((s) => s.copyWith(themeMode: 'system')),
              ),
              for (final palette in GlassPalettes.all)
                _ThemeSwatch(
                  label: switch (palette.id) {
                    'midnight' => strings.themeMidnight,
                    'indigo' => strings.themeIndigo,
                    'petroleum' => strings.themePetroleum,
                    'cream' => strings.themeCream,
                    'rose' => strings.themeRose,
                    'ocean' => strings.themeOcean,
                    'aurora' => strings.themeAurora,
                    'sunset' => strings.themeSunset,
                    'lavender' => strings.themeLavender,
                    'snow' => strings.themeSnow,
                    _ => strings.themeForest,
                  },
                  colors: palette.blobs,
                  selected: settings.themeMode == palette.id,
                  onTap: () => save((s) => s.copyWith(themeMode: palette.id)),
                ),
            ],
          ),
          const SizedBox(height: 8),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(strings.killSwitch),
            subtitle: Text(strings.killSwitchHint),
            value: settings.killSwitch,
            onChanged: (value) => save((s) => s.copyWith(killSwitch: value)),
          ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(strings.windowsSystemProxy),
            subtitle: Text(strings.windowsSystemProxyHint),
            value: settings.windowsSystemProxy,
            onChanged: (value) =>
                save((s) => s.copyWith(windowsSystemProxy: value)),
          ),
          const SizedBox(height: 12),
          Text(
            '${strings.subscriptionAutoUpdate}: '
            '${(_updateHoursDraft ?? settings.subscriptionUpdateHours).round()} '
            '${strings.hours}',
          ),
          Slider(
            value: _updateHoursDraft ??
                settings.subscriptionUpdateHours.toDouble(),
            min: 1,
            max: 72,
            divisions: 71,
            label:
                '${(_updateHoursDraft ?? settings.subscriptionUpdateHours).round()}',
            onChanged: (value) => setState(() => _updateHoursDraft = value),
            onChangeEnd: (value) {
              save(
                (s) => s.copyWith(subscriptionUpdateHours: value.round()),
              );
              setState(() => _updateHoursDraft = null);
            },
          ),
          const Divider(height: 32),
          _SectionTitle(strings.autoFailover),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(strings.autoFailover),
            subtitle: Text(strings.autoFailoverHint),
            value: settings.autoFailover,
            onChanged: (value) => save((s) => s.copyWith(autoFailover: value)),
          ),
          if (settings.routingPreset == RoutingPreset.smart)
            Text(strings.smartRoutingHint),
          const SizedBox(height: 8),
          _SectionTitle(strings.dnsLeakTest),
          Text(strings.dnsLeakHint),
          const SizedBox(height: 8),
          FilledButton.tonalIcon(
            onPressed: _dnsLeakRunning ? null : () => _runDnsLeakTest(),
            icon: _dnsLeakRunning
                ? const SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  )
                : const Icon(Icons.dns_outlined),
            label: Text(strings.dnsLeakRun),
          ),
          if (_dnsLeakFailed)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text(strings.dnsLeakFailed),
            ),
          if (_dnsLeakResult != null) ...<Widget>[
            const SizedBox(height: 8),
            Row(
              children: <Widget>[
                Icon(
                  _dnsLeakResult!.leakSuspected
                      ? Icons.warning_amber_outlined
                      : Icons.verified_user_outlined,
                  color: _dnsLeakResult!.leakSuspected
                      ? Theme.of(context).colorScheme.error
                      : Theme.of(context).colorScheme.primary,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    _dnsLeakResult!.leakSuspected
                        ? strings.dnsLeakWarn
                        : strings.dnsLeakOk,
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                ),
              ],
            ),
            if (_dnsLeakResult!.exitIp != null)
              Text(
                '${strings.exitIpLabel}: ${_dnsLeakResult!.exitIp}'
                '${_dnsLeakResult!.exitCountry != null ? ' (${_dnsLeakResult!.exitCountry})' : ''}',
              ),
            Text('${strings.dnsResolversLabel}:'),
            for (final resolver in _dnsLeakResult!.resolvers)
              Text(
                '• ${resolver.ip}'
                '${resolver.country != null ? ' — ${resolver.country}' : ''}'
                '${resolver.asn != null ? ' (${resolver.asn})' : ''}',
              ),
          ],
          const Divider(height: 32),
          _SectionTitle(strings.providerImport),
          Text(strings.providerImportHint),
          const SizedBox(height: 8),
          Text(strings.providerWireGuardHint),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              FilledButton.tonalIcon(
                onPressed: () => launchUrl(
                  Uri.parse('https://windscribe.com/getconfig/wireguard'),
                  mode: LaunchMode.externalApplication,
                ),
                icon: const Icon(Icons.open_in_new),
                label: const Text('Windscribe'),
              ),
              FilledButton.tonalIcon(
                onPressed: () => launchUrl(
                  Uri.parse(
                    'https://my.surfshark.com/vpn/manual-setup/main/wireguard',
                  ),
                  mode: LaunchMode.externalApplication,
                ),
                icon: const Icon(Icons.open_in_new),
                label: const Text('Surfshark'),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            strings.openGenerator,
            style: Theme.of(context).textTheme.bodySmall,
          ),
          const Divider(height: 32),
          Row(
            children: <Widget>[
              Expanded(child: _SectionTitle(strings.diagnostics)),
              IconButton(
                tooltip: strings.refreshLog,
                icon: const Icon(Icons.refresh),
                onPressed: () => setState(() {}),
              ),
            ],
          ),
          FilledButton.tonalIcon(
            onPressed: () async {
              final log = ref.read(diagnosticsLogProvider).exportRedacted();
              await Clipboard.setData(ClipboardData(text: log));
              if (!context.mounted) return;
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(content: Text(strings.copied)),
              );
            },
            icon: const Icon(Icons.copy_outlined),
            label: Text(strings.copyRedactedLog),
          ),
          const SizedBox(height: 8),
          _DiagnosticsViewer(emptyText: strings.diagnosticsEmpty),
          const SizedBox(height: 24),
        ],
      ),
    );
  }

  String _presetLabel(RoutingPreset preset, AppStrings strings) {
    return switch (preset) {
      RoutingPreset.global => strings.routingGlobal,
      RoutingPreset.bypassIran => strings.routingBypassIran,
      RoutingPreset.bypassLan => strings.routingBypassLan,
      RoutingPreset.adBlock => strings.routingAdBlock,
      RoutingPreset.smart => strings.smartRouting,
    };
  }

  void _addSplitApp(AppSettings settings, AppStrings strings) {
    final value = _splitController.text.trim();
    if (value.isEmpty) {
      _showMessage(strings.enterValueFirst);
      return;
    }
    if (settings.splitTunnelApps.contains(value)) {
      _showMessage(strings.alreadyAdded);
      return;
    }
    _splitController.clear();
    ref.read(settingsProvider.notifier).mutate(
          (s) => s.copyWith(
            splitTunnelApps: <String>[...s.splitTunnelApps, value],
          ),
        );
  }

  Future<void> _runDnsLeakTest() async {
    setState(() {
      _dnsLeakRunning = true;
      _dnsLeakFailed = false;
    });
    try {
      final result = await DnsLeakTester.run();
      if (!mounted) return;
      setState(() => _dnsLeakResult = result);
    } on Object catch (e) {
      ref.read(diagnosticsLogProvider).add('dns leak test failed: $e');
      if (!mounted) return;
      setState(() => _dnsLeakFailed = true);
    } finally {
      if (mounted) setState(() => _dnsLeakRunning = false);
    }
  }

  Future<void> _registerWarp(AppSettings settings) async {
    final strings = AppStrings.of(context);
    setState(() => _warpRegistering = true);
    try {
      final account = await ref.read(coreBridgeProvider).registerWarp();
      await ref
          .read(secureStoreProvider)
          .write(SecureStore.warpAccountKey, jsonEncode(account));
      await ref
          .read(settingsProvider.notifier)
          .mutate((s) => s.copyWith(warpRegistered: true));
      ref.read(diagnosticsLogProvider).add('warp registered');
      if (!mounted) return;
      _showMessage(strings.warpRegistered);
    } on Object catch (e) {
      ref.read(diagnosticsLogProvider).add('warp register failed: $e');
      if (!mounted) return;
      _showMessage('${strings.warpRegisterFailed}: $e');
    } finally {
      if (mounted) setState(() => _warpRegistering = false);
    }
  }
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle(this.text);

  final String text;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Semantics(
        header: true,
        child: Text(text, style: Theme.of(context).textTheme.titleLarge),
      ),
    );
  }
}

class _DomainField extends StatelessWidget {
  const _DomainField({
    required this.controller,
    required this.label,
    required this.hint,
    required this.onChanged,
  });

  final TextEditingController controller;
  final String label;
  final String hint;
  final ValueChanged<String> onChanged;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: TextField(
        controller: controller,
        minLines: 2,
        maxLines: 4,
        decoration: InputDecoration(
          labelText: label,
          hintText: hint,
          border: const OutlineInputBorder(),
        ),
        onChanged: onChanged,
      ),
    );
  }
}

class _DiagnosticsViewer extends ConsumerWidget {
  const _DiagnosticsViewer({required this.emptyText});

  final String emptyText;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final entries = ref.watch(diagnosticsLogProvider).entries;
    if (entries.isEmpty) return Text(emptyText);
    return Container(
      constraints: const BoxConstraints(maxHeight: 240),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        border: Border.all(color: Theme.of(context).dividerColor),
        borderRadius: BorderRadius.circular(8),
      ),
      child: ListView.builder(
        shrinkWrap: true,
        itemCount: entries.length,
        itemBuilder: (context, index) => SelectableText(
          entries[index],
          style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
        ),
      ),
    );
  }
}

/// Liquid Glass theme picker swatch: gradient orb + label, ring when
/// selected.
class _ThemeSwatch extends StatelessWidget {
  const _ThemeSwatch({
    required this.label,
    required this.colors,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final List<Color> colors;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(20),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          AnimatedContainer(
            duration: const Duration(milliseconds: 280),
            curve: Curves.easeOutBack,
            width: 54,
            height: 54,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              gradient: LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: colors,
              ),
              border: Border.all(
                color: selected ? scheme.primary : Colors.white24,
                width: selected ? 3 : 1,
              ),
              boxShadow: <BoxShadow>[
                BoxShadow(
                  color: colors.first.withValues(alpha: 0.45),
                  blurRadius: 16,
                  offset: const Offset(0, 6),
                ),
              ],
            ),
            child: selected
                ? const Icon(Icons.check, color: Colors.white, size: 24)
                : null,
          ),
          const SizedBox(height: 6),
          Text(
            label,
            style: TextStyle(
              fontSize: 12,
              fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
            ),
          ),
        ],
      ),
    );
  }
}

import 'dart:async';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import 'core/crash_log.dart';
import 'core/providers.dart';
import 'platform/app_tray.dart';
import 'features/home/home_screen.dart';
import 'features/profiles/profiles_screen.dart';
import 'features/settings/settings_screen.dart';
import 'design/liquid_glass.dart';
import 'l10n/app_strings.dart';

void main() {
  // Zone guard + framework/platform error hooks: uncaught async errors
  // used to vanish (or kill the Windows app silently). They now land in
  // the diagnostics log and crash.log (redacted) and the app keeps
  // running where it safely can.
  runZonedGuarded<void>(() {
    WidgetsFlutterBinding.ensureInitialized();
    if (Platform.isWindows || Platform.isLinux || Platform.isMacOS) {
      sqfliteFfiInit();
      databaseFactory = databaseFactoryFfi;
    }
    final container = ProviderContainer();
    void record(Object error, StackTrace? stack) {
      container.read(diagnosticsLogProvider).add('uncaught error: $error');
      unawaited(appendCrashLog('uncaught error: $error', stack));
    }

    FlutterError.onError = (details) {
      FlutterError.presentError(details);
      record(details.exception, details.stack);
    };
    ui.PlatformDispatcher.instance.onError = (error, stack) {
      record(error, stack);
      return true;
    };
    if (Platform.isWindows) {
      _initTray(container);
    }
    runApp(
      UncontrolledProviderScope(
        container: container,
        child: const UniGateApp(),
      ),
    );
  }, (error, stack) {
    unawaited(appendCrashLog('zone error: $error', stack));
  });
}

AppTray? _tray;

void _initTray(ProviderContainer container) {
  final tray = AppTray(
    onToggleConnection: () async {
      final connection = container.read(connectionProvider);
      if (connection.running) {
        await container.read(connectionProvider.notifier).disconnect();
      } else {
        final settings = container.read(settingsProvider);
        final library = container.read(libraryProvider);
        final node = resolveSelectedNode(library, settings);
        if (node != null) {
          await container.read(connectionProvider.notifier).connect(node);
        }
      }
      _syncTray(container);
    },
    onQuit: () async {
      await container.read(connectionProvider.notifier).disconnect();
      await _tray?.hide();
      exit(0);
    },
  );
  _tray = tray;
  container.listen(connectionProvider, (_, __) {
    _syncTray(container);
  });
  _syncTray(container);
}

void _syncTray(ProviderContainer container) {
  final tray = _tray;
  if (tray == null) return;
  final settings = container.read(settingsProvider);
  final connection = container.read(connectionProvider);
  final strings = AppStrings(
    resolveAppLocale(
      settings.localeChoice,
      WidgetsBinding.instance.platformDispatcher.locales,
    ),
  );
  final toggleLabel = connection.running ? strings.disconnect : strings.connect;
  final tooltip =
      'UniGate - ${connection.running ? strings.connected : strings.disconnected}';
  if (tray.isVisible) {
    tray.update(
      toggleLabel: toggleLabel,
      quitLabel: strings.quit,
      tooltip: tooltip,
    );
  } else {
    tray.show(
      toggleLabel: toggleLabel,
      quitLabel: strings.quit,
      tooltip: tooltip,
    );
  }
}

class UniGateApp extends ConsumerStatefulWidget {
  const UniGateApp({super.key});

  @override
  ConsumerState<UniGateApp> createState() => _UniGateAppState();
}

class _UniGateAppState extends ConsumerState<UniGateApp>
    with WidgetsBindingObserver {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    // Follow device language changes while the choice is "system".
    if (mounted) setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    // Only theme/locale rebuild the whole app; watching all of
    // settings rebuilt MaterialApp on every toggle/slider save.
    final appearance = ref.watch(
      settingsProvider.select((s) => (s.themeMode, s.localeChoice)),
    );
    final palette = GlassPalettes.resolve(
      appearance.$1,
      WidgetsBinding.instance.platformDispatcher.platformBrightness,
    );
    return MaterialApp(
      title: 'UniGate',
      debugShowCheckedModeBanner: false,
      locale: resolveAppLocale(
        appearance.$2,
        WidgetsBinding.instance.platformDispatcher.locales,
      ),
      supportedLocales: AppStrings.supportedLocales,
      localizationsDelegates: const <LocalizationsDelegate<Object>>[
        AppStrings.delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      theme: palette.toThemeData(),
      home: AppShell(palette: palette),
    );
  }
}

class AppShell extends ConsumerStatefulWidget {
  const AppShell({super.key, required this.palette});

  final GlassPalette palette;

  @override
  ConsumerState<AppShell> createState() => _AppShellState();
}

class _AppShellState extends ConsumerState<AppShell> {
  int _index = 0;

  // Screens are built lazily on first visit instead of all three at
  // startup: IndexedStack previously constructed Home + Profiles +
  // Settings (and their provider watches) before the first frame.
  final Set<int> _visited = <int>{0};

  @override
  Widget build(BuildContext context) {
    // Keep the subscription auto-update scheduler alive for the session.
    ref.watch(subscriptionSchedulerProvider);
    final strings = AppStrings.of(context);
    // Settings load/save failures used to vanish into the log.
    ref.listen<String?>(settingsErrorProvider, (_, error) {
      if (error == null) return;
      ScaffoldMessenger.of(context)
        ..hideCurrentSnackBar()
        ..showSnackBar(
          SnackBar(content: Text('${strings.settingsSaveFailed} $error')),
        );
      ref.read(settingsErrorProvider.notifier).state = null;
    });
    return GlassBackground(
      palette: widget.palette,
      child: Scaffold(
        body: Padding(
          // Clear the floating glass navigation pill.
          padding: const EdgeInsets.only(bottom: 104),
          child: IndexedStack(
            index: _index,
            children: <Widget>[
              if (_visited.contains(0))
                const HomeScreen()
              else
                const SizedBox.shrink(),
              if (_visited.contains(1))
                const ProfilesScreen()
              else
                const SizedBox.shrink(),
              if (_visited.contains(2))
                const SettingsScreen()
              else
                const SizedBox.shrink(),
            ],
          ),
        ),
        bottomNavigationBar: GlassNavBar(
          palette: widget.palette,
          index: _index,
          onChanged: (index) => setState(() {
            _index = index;
            _visited.add(index);
          }),
          items: <({IconData icon, IconData selectedIcon, String label})>[
            (
              icon: Icons.home_outlined,
              selectedIcon: Icons.home,
              label: strings.home,
            ),
            (
              icon: Icons.list_alt_outlined,
              selectedIcon: Icons.list_alt,
              label: strings.profiles,
            ),
            (
              icon: Icons.settings_outlined,
              selectedIcon: Icons.settings,
              label: strings.settings,
            ),
          ],
        ),
      ),
    );
  }
}

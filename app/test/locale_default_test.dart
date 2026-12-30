import 'dart:ui';

import 'package:flutter_test/flutter_test.dart';
import 'package:unigate/core/models.dart';
import 'package:unigate/l10n/app_strings.dart';

void main() {
  group('resolveAppLocale', () {
    test('Persian device defaults to Persian', () {
      expect(
        resolveAppLocale('system', const <Locale>[Locale('fa', 'IR')]),
        const Locale('fa'),
      );
    });

    test('first supported device locale wins', () {
      expect(
        resolveAppLocale(
          'system',
          const <Locale>[Locale('ja'), Locale('fa'), Locale('en')],
        ),
        const Locale('fa'),
      );
    });

    test('unsupported device locales fall back to English', () {
      expect(
        resolveAppLocale('system', const <Locale>[Locale('ja')]),
        const Locale('en'),
      );
      expect(resolveAppLocale('system', const <Locale>[]), const Locale('en'));
    });

    test('explicit choice beats device locale', () {
      expect(
        resolveAppLocale('en', const <Locale>[Locale('fa')]),
        const Locale('en'),
      );
      expect(
        resolveAppLocale('fa', const <Locale>[Locale('en')]),
        const Locale('fa'),
      );
    });
  });

  group('stored locale migration', () {
    test('fresh settings follow the device', () {
      expect(const AppSettings().localeChoice, 'system');
      expect(AppSettings.fromJson(<String, dynamic>{}).localeChoice, 'system');
    });

    test('legacy default English becomes system (device) choice', () {
      // Old builds persisted 'en' by default on every settings save,
      // which pinned Persian devices to English.
      expect(
        AppSettings.fromJson(<String, dynamic>{'localeCode': 'en'})
            .localeChoice,
        'system',
      );
    });

    test('legacy explicit Persian stays explicit', () {
      expect(
        AppSettings.fromJson(<String, dynamic>{'localeCode': 'fa'})
            .localeChoice,
        'fa',
      );
    });

    test('explicit choice round-trips', () {
      const settings = AppSettings(localeChoice: 'en');
      expect(
        AppSettings.fromJson(settings.toJson()).localeChoice,
        'en',
      );
    });
  });
}

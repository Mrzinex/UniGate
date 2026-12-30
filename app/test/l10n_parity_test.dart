import 'package:flutter_test/flutter_test.dart';
import 'package:unigate/l10n/app_strings.dart';

void main() {
  test('all locales have identical key sets', () {
    for (final entry in AppStrings.allMaps.entries) {
      expect(entry.value.keys.toSet(), AppStrings.enKeys,
          reason: 'locale ${entry.key}');
    }
  });

  test('all strings are non-empty in every locale', () {
    for (final locale in AppStrings.allMaps.entries) {
      for (final entry in locale.value.entries) {
        expect(entry.value.trim(), isNotEmpty,
            reason: '${locale.key} ${entry.key}');
      }
    }
  });

  test('ten languages are offered with native names', () {
    expect(AppStrings.supportedLocales.length, 10);
    expect(
        AppStrings.languageNames.keys,
        containsAll(<String>[
          'en',
          'fa',
          'ru',
          'ar',
          'tr',
          'de',
          'es',
          'fr',
          'zh',
          'pt',
        ]));
    expect(AppStrings.allMaps.length, 10);
  });
}

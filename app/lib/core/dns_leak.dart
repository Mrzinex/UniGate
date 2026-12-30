import 'dart:convert';
import 'dart:io';
import 'dart:math';

/// One DNS resolver observed by the leak test.
class DnsResolverInfo {
  const DnsResolverInfo({required this.ip, this.country, this.asn});

  final String ip;
  final String? country;
  final String? asn;
}

/// Result of a DNS leak check.
class DnsLeakResult {
  const DnsLeakResult({
    required this.resolvers,
    this.exitIp,
    this.exitCountry,
    required this.leakSuspected,
  });

  final List<DnsResolverInfo> resolvers;
  final String? exitIp;
  final String? exitCountry;

  /// True when a resolver sits in a different country than the tunnel
  /// exit — the classic sign that DNS bypasses the tunnel. Public
  /// resolvers (Cloudflare/Google) chosen deliberately can also trip
  /// this; the UI shows the raw list so the user can judge.
  final bool leakSuspected;
}

/// DNS leak detection via the bash.ws test service.
///
/// How it works: bash.ws controls the authoritative nameserver for
/// *.bash.ws. We resolve ten never-before-seen hostnames under a fresh
/// test id through the *system* resolver (what other apps use), then
/// ask bash.ws which recursive resolvers actually queried it. That
/// reveals the real resolver egress — configuration claims cannot fake
/// it. The service sees the user's IP and resolvers; the settings UI
/// discloses this before the user runs the test.
abstract final class DnsLeakTester {
  static Future<DnsLeakResult> run() async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 10);
    try {
      final id = await _getText(client, 'https://bash.ws/id');
      final testId = id.trim();
      if (testId.isEmpty) {
        throw const SocketException('empty dns leak test id');
      }
      // Trigger lookups through the platform resolver. Failures are
      // expected (the names may not resolve to anything useful); what
      // matters is that the recursive resolver queries bash.ws.
      final random = Random.secure();
      await Future.wait(<Future<void>>[
        for (var i = 1; i <= 10; i++)
          InternetAddress.lookup(
            '$i-${random.nextInt(1 << 30)}.$testId.bash.ws',
          ).then((_) {}, onError: (_) {}),
      ]);
      // Give resolvers a moment to reach the authoritative server.
      await Future<void>.delayed(const Duration(seconds: 2));
      final body = await _getText(
        client,
        'https://bash.ws/dnsleak/test/$testId?json',
      );
      final decoded = jsonDecode(body);
      final resolvers = <DnsResolverInfo>[];
      if (decoded is List) {
        for (final entry in decoded) {
          if (entry is Map && entry['type'] == 'dns') {
            resolvers.add(
              DnsResolverInfo(
                ip: '${entry['ip'] ?? ''}',
                country: entry['country_name'] as String?,
                asn: entry['asn'] as String?,
              ),
            );
          }
        }
      }
      if (resolvers.isEmpty) {
        throw const SocketException('no resolvers observed');
      }
      String? exitIp;
      String? exitCountry;
      try {
        final trace = await _getText(
          client,
          'https://www.cloudflare.com/cdn-cgi/trace',
        );
        for (final line in trace.split('\n')) {
          if (line.startsWith('ip=')) exitIp = line.substring(3).trim();
          if (line.startsWith('loc=')) exitCountry = line.substring(4).trim();
        }
      } on Object {
        // Exit info is best-effort; resolvers alone still help.
      }
      final leak = exitCountry != null &&
          resolvers.any(
            (r) =>
                r.country != null &&
                r.country!.isNotEmpty &&
                !_countryMatches(r.country!, exitCountry!),
          );
      return DnsLeakResult(
        resolvers: resolvers,
        exitIp: exitIp,
        exitCountry: exitCountry,
        leakSuspected: leak,
      );
    } finally {
      client.close(force: true);
    }
  }

  static bool _countryMatches(String resolverCountry, String exitCode) {
    // bash.ws returns full country names, Cloudflare returns ISO codes.
    // Only flag the unambiguous case via a small common mapping; when
    // we cannot compare, do not cry wolf.
    const names = <String, String>{
      'IR': 'Iran',
      'US': 'United States',
      'DE': 'Germany',
      'NL': 'Netherlands',
      'GB': 'United Kingdom',
      'FR': 'France',
      'TR': 'Turkey',
      'AE': 'United Arab Emirates',
      'FI': 'Finland',
      'SE': 'Sweden',
      'CH': 'Switzerland',
      'SG': 'Singapore',
      'JP': 'Japan',
      'CA': 'Canada',
      'AU': 'Australia',
      'RU': 'Russia',
      'PL': 'Poland',
      'ES': 'Spain',
      'IT': 'Italy',
      'KR': 'South Korea',
      'IN': 'India',
      'BR': 'Brazil',
    };
    final expected = names[exitCode.toUpperCase()];
    if (expected == null) return true;
    return resolverCountry.toLowerCase().contains(expected.toLowerCase());
  }

  static Future<String> _getText(HttpClient client, String url) async {
    final request = await client.getUrl(Uri.parse(url));
    request.headers.set(HttpHeaders.userAgentHeader, 'UniGate');
    final response = await request.close().timeout(
          const Duration(seconds: 15),
        );
    if (response.statusCode != 200) {
      throw HttpException('HTTP ${response.statusCode}', uri: Uri.parse(url));
    }
    return response.transform(utf8.decoder).join();
  }
}

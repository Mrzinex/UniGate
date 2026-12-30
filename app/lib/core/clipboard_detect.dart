import 'dart:convert';

enum ImportKind { subscriptionUrl, singleUri, wireguardConf, base64, unknown }

const _nodeSchemes = <String>{
  'vless',
  'vmess',
  'trojan',
  'ss',
  'ssr',
  'hysteria',
  'hysteria2',
  'hy2',
  'tuic',
  'wireguard',
  'wg',
  'socks',
  'socks5',
  'http-proxy',
  'anytls',
  'naive+https',
  'naive+quic',
  'shadowtls',
  'ssh',
  'masque',
  'slipnet',
  'slipnet-enc',
  'slipnet-bundle-enc',
  'ssconf',
  'ssd',
  'hiddify',
  'nekobox',
  'sn',
};

ImportKind classifyImport(String rawInput) {
  final raw = rawInput.trim();
  if (raw.isEmpty) return ImportKind.unknown;

  if (_looksLikeWireGuardConf(raw)) return ImportKind.wireguardConf;

  // Structured formats the core parser understands: sing-box / Xray /
  // SIP008 JSON, Clash YAML, Surge/Loon/Quantumult X INI profiles and
  // OpenVPN .ovpn files. The core does the real parsing and reports
  // precise errors; this gate only decides "worth trying".
  final lowerRaw = raw.toLowerCase();
  if (raw.startsWith('{') || raw.startsWith('[')) {
    return ImportKind.singleUri;
  }
  if (lowerRaw.contains('proxies:') ||
      lowerRaw.contains('[proxy]') ||
      lowerRaw.contains('[server_local]') ||
      lowerRaw.contains('[server_remote]') ||
      (lowerRaw.contains('remote ') && lowerRaw.contains('client'))) {
    return ImportKind.singleUri;
  }
  // NetMod nm-*:// links.
  if (lowerRaw.startsWith('nm-') && lowerRaw.contains('://')) {
    return ImportKind.singleUri;
  }

  final lines = raw
      .split(RegExp(r'\r?\n'))
      .map((l) => l.trim())
      .where((l) => l.isNotEmpty)
      .toList();

  if (lines.isNotEmpty && lines.every(_isNodeUri)) {
    return ImportKind.singleUri;
  }

  final lower = raw.toLowerCase();
  if (lower.startsWith('tg://proxy') ||
      lower.startsWith('https://t.me/proxy') ||
      lower.startsWith('http://t.me/proxy')) {
    return ImportKind.singleUri;
  }

  if (lines.length == 1 &&
      (lower.startsWith('http://') || lower.startsWith('https://'))) {
    final uri = Uri.tryParse(raw);
    if (uri != null && uri.host.isNotEmpty) {
      return ImportKind.subscriptionUrl;
    }
    return ImportKind.unknown;
  }

  if (_looksLikeBase64Payload(raw)) return ImportKind.base64;

  return ImportKind.unknown;
}

bool _looksLikeWireGuardConf(String raw) {
  final lower = raw.toLowerCase();
  return lower.contains('[interface]') &&
      lower.contains('privatekey') &&
      lower.contains('[peer]');
}

bool _isNodeUri(String line) {
  final sep = line.indexOf('://');
  if (sep <= 0) return false;
  final scheme = line.substring(0, sep).toLowerCase();
  return _nodeSchemes.contains(scheme);
}

bool _looksLikeBase64Payload(String raw) {
  final compact = raw.replaceAll(RegExp(r'\s+'), '');
  if (compact.length < 16) return false;
  if (!RegExp(r'^[A-Za-z0-9+/=_-]+$').hasMatch(compact)) return false;
  var normalized = compact.replaceAll('-', '+').replaceAll('_', '/');
  final remainder = normalized.length % 4;
  if (remainder == 1) return false;
  if (remainder != 0) {
    normalized = normalized.padRight(normalized.length + (4 - remainder), '=');
  }
  try {
    final decoded = utf8.decode(base64.decode(normalized));
    return decoded.contains('://') ||
        _looksLikeWireGuardConf(decoded) ||
        decoded.trim().startsWith('{') ||
        decoded.trim().startsWith('[');
  } on FormatException {
    return false;
  }
}

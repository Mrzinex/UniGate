class SubscriptionInfo {
  const SubscriptionInfo({
    this.upload = 0,
    this.download = 0,
    this.total = 0,
    this.expire = 0,
    this.title,
    this.updateIntervalHours,
    this.supportUrl,
    this.webPageUrl,
  });

  final int upload;
  final int download;
  final int total;
  final int expire;
  final String? title;
  final int? updateIntervalHours;
  final String? supportUrl;
  final String? webPageUrl;

  int get used => upload + download;
  bool get isUnlimited => total <= 0;

  /// True when the panel actually sent subscription-userinfo data. The
  /// core always returns a metadata object for subscription fetches, so
  /// an all-zero object means "headers absent / quota unknown", not
  /// "unlimited": only claim unlimited when some header data exists
  /// (a real unlimited plan still reports expire and/or usage).
  bool get hasHeaderData => total > 0 || expire > 0 || used > 0;
  bool get quotaKnown => hasHeaderData;
  int? get remainingBytes =>
      isUnlimited ? null : (total - used).clamp(0, total).toInt();
  double? get usedFraction =>
      isUnlimited ? null : (used / total).clamp(0.0, 1.0).toDouble();

  bool isExpiredAt(DateTime now) =>
      expire > 0 && now.millisecondsSinceEpoch ~/ 1000 >= expire;

  int? daysToExpiry(DateTime now) {
    if (expire <= 0) return null;
    final expiry =
        DateTime.fromMillisecondsSinceEpoch(expire * 1000, isUtc: true);
    final diff = expiry.difference(now.toUtc());
    if (diff.isNegative) return 0;
    return (diff.inSeconds / Duration.secondsPerDay).ceil();
  }

  factory SubscriptionInfo.fromJson(Map<String, dynamic> json) {
    int asInt(Object? v) => v is num ? v.toInt() : int.tryParse('$v') ?? 0;
    return SubscriptionInfo(
      upload: asInt(json['upload']),
      download: asInt(json['download']),
      total: asInt(json['total']),
      expire: asInt(json['expire']),
      title: json['title'] as String?,
      updateIntervalHours:
          (json['updateInterval'] ?? json['update_interval_hours']) == null
              ? null
              : asInt(json['updateInterval'] ?? json['update_interval_hours']),
      supportUrl: (json['supportUrl'] ?? json['support_url']) as String?,
      webPageUrl: (json['webPageUrl'] ?? json['web_page_url']) as String?,
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'upload': upload,
        'download': download,
        'total': total,
        'expire': expire,
        'title': title,
        'updateInterval': updateIntervalHours,
        'supportUrl': supportUrl,
        'webPageUrl': webPageUrl,
      };
}

class Profile {
  const Profile({
    required this.id,
    required this.title,
    required this.sourceType,
    this.subscriptionSecretKey,
    this.subscription,
    required this.createdAtMs,
    this.updatedAtMs = 0,
  });

  final String id;
  final String title;
  final String sourceType;
  final String? subscriptionSecretKey;
  final SubscriptionInfo? subscription;
  final int createdAtMs;

  /// Last successful subscription refresh (epoch ms); 0 means never, in
  /// which case [createdAtMs] is the scheduling baseline.
  final int updatedAtMs;

  bool get isSubscription => subscriptionSecretKey != null;

  int get lastUpdatedMs => updatedAtMs > 0 ? updatedAtMs : createdAtMs;

  Profile copyWith({
    String? title,
    SubscriptionInfo? subscription,
    int? updatedAtMs,
  }) {
    return Profile(
      id: id,
      title: title ?? this.title,
      sourceType: sourceType,
      subscriptionSecretKey: subscriptionSecretKey,
      subscription: subscription ?? this.subscription,
      createdAtMs: createdAtMs,
      updatedAtMs: updatedAtMs ?? this.updatedAtMs,
    );
  }
}

class NodeProfile {
  const NodeProfile({
    required this.id,
    required this.profileId,
    required this.name,
    required this.protocol,
    required this.server,
    required this.port,
    required this.secretKey,
  });

  final String id;
  final String profileId;
  final String name;
  final String protocol;
  final String server;
  final int port;
  final String secretKey;

  String get tag => id;
}

class MtProtoProxy {
  const MtProtoProxy({
    required this.id,
    required this.profileId,
    required this.name,
    required this.host,
    required this.port,
    required this.secretKey,
  });

  final String id;
  final String profileId;
  final String name;
  final String host;
  final int port;
  final String secretKey;
}

class UsageDay {
  const UsageDay({
    required this.day,
    required this.upBytes,
    required this.downBytes,
  });

  final String day;
  final int upBytes;
  final int downBytes;

  int get totalBytes => upBytes + downBytes;

  UsageDay plus(int up, int down) =>
      UsageDay(day: day, upBytes: upBytes + up, downBytes: downBytes + down);
}

enum RoutingPreset { global, bypassIran, bypassLan, adBlock, smart }

enum WarpMode { all, sensitive }

class AppSettings {
  const AppSettings({
    this.localeChoice = 'system',
    this.themeMode = 'system',
    this.routingPreset = RoutingPreset.bypassIran,
    this.customDirectDomains = const <String>[],
    this.customProxyDomains = const <String>[],
    this.customBlockDomains = const <String>[],
    this.splitTunnelApps = const <String>[],
    this.autoPilot = false,
    this.warpEnabled = false,
    this.warpMode = WarpMode.sensitive,
    this.warpDomains = const <String>[],
    this.warpRegistered = false,
    this.gamingEnabled = false,
    this.jitterThresholdMs = 30,
    this.aggressiveKeepalive = true,
    this.gameAppsOnly = false,
    this.subscriptionUpdateHours = 12,
    this.killSwitch = false,
    this.windowsSystemProxy = false,
    this.autoFailover = false,
    this.activeNodeId,
    this.activeProfileId,
  });

  /// 'system' (follow device) or a supported language code. Explicit
  /// the default follows the device locale.
  final String localeChoice;
  final String themeMode;
  final RoutingPreset routingPreset;
  final List<String> customDirectDomains;
  final List<String> customProxyDomains;
  final List<String> customBlockDomains;
  final List<String> splitTunnelApps;
  final bool autoPilot;
  final bool warpEnabled;
  final WarpMode warpMode;
  final List<String> warpDomains;
  final bool warpRegistered;
  final bool gamingEnabled;
  final int jitterThresholdMs;
  final bool aggressiveKeepalive;
  final bool gameAppsOnly;
  final int subscriptionUpdateHours;

  /// Strict-route kill switch: traffic is blocked rather than leaked
  /// outside the tunnel when the node drops.
  final bool killSwitch;

  /// Windows only: point the per-user system proxy at the core's mixed
  /// inbound while connected (fallback when TUN is unavailable).
  final bool windowsSystemProxy;

  /// Auto Failover: build the core config with every node from the
  /// active profile in a urltest group, so traffic moves to the next
  /// fastest node automatically when the active one drops.
  final bool autoFailover;
  final String? activeNodeId;
  final String? activeProfileId;

  AppSettings copyWith({
    String? localeChoice,
    String? themeMode,
    RoutingPreset? routingPreset,
    List<String>? customDirectDomains,
    List<String>? customProxyDomains,
    List<String>? customBlockDomains,
    List<String>? splitTunnelApps,
    bool? autoPilot,
    bool? warpEnabled,
    WarpMode? warpMode,
    List<String>? warpDomains,
    bool? warpRegistered,
    bool? gamingEnabled,
    int? jitterThresholdMs,
    bool? aggressiveKeepalive,
    bool? gameAppsOnly,
    int? subscriptionUpdateHours,
    bool? killSwitch,
    bool? windowsSystemProxy,
    bool? autoFailover,
    String? activeNodeId,
    String? activeProfileId,
    bool clearActiveNode = false,
    bool clearActiveProfile = false,
  }) {
    return AppSettings(
      localeChoice: localeChoice ?? this.localeChoice,
      themeMode: themeMode ?? this.themeMode,
      routingPreset: routingPreset ?? this.routingPreset,
      customDirectDomains: customDirectDomains ?? this.customDirectDomains,
      customProxyDomains: customProxyDomains ?? this.customProxyDomains,
      customBlockDomains: customBlockDomains ?? this.customBlockDomains,
      splitTunnelApps: splitTunnelApps ?? this.splitTunnelApps,
      autoPilot: autoPilot ?? this.autoPilot,
      warpEnabled: warpEnabled ?? this.warpEnabled,
      warpMode: warpMode ?? this.warpMode,
      warpDomains: warpDomains ?? this.warpDomains,
      warpRegistered: warpRegistered ?? this.warpRegistered,
      gamingEnabled: gamingEnabled ?? this.gamingEnabled,
      jitterThresholdMs: jitterThresholdMs ?? this.jitterThresholdMs,
      aggressiveKeepalive: aggressiveKeepalive ?? this.aggressiveKeepalive,
      gameAppsOnly: gameAppsOnly ?? this.gameAppsOnly,
      subscriptionUpdateHours:
          subscriptionUpdateHours ?? this.subscriptionUpdateHours,
      killSwitch: killSwitch ?? this.killSwitch,
      windowsSystemProxy: windowsSystemProxy ?? this.windowsSystemProxy,
      autoFailover: autoFailover ?? this.autoFailover,
      activeNodeId:
          clearActiveNode ? null : (activeNodeId ?? this.activeNodeId),
      activeProfileId:
          clearActiveProfile ? null : (activeProfileId ?? this.activeProfileId),
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'localeChoice': localeChoice,
        'localeCode': localeChoice == 'system' ? 'en' : localeChoice,
        'themeMode': themeMode,
        'routingPreset': routingPreset.name,
        'customDirectDomains': customDirectDomains,
        'customProxyDomains': customProxyDomains,
        'customBlockDomains': customBlockDomains,
        'splitTunnelApps': splitTunnelApps,
        'autoPilot': autoPilot,
        'warpEnabled': warpEnabled,
        'warpMode': warpMode.name,
        'warpDomains': warpDomains,
        'warpRegistered': warpRegistered,
        'gamingEnabled': gamingEnabled,
        'jitterThresholdMs': jitterThresholdMs,
        'aggressiveKeepalive': aggressiveKeepalive,
        'gameAppsOnly': gameAppsOnly,
        'subscriptionUpdateHours': subscriptionUpdateHours,
        'killSwitch': killSwitch,
        'windowsSystemProxy': windowsSystemProxy,
        'autoFailover': autoFailover,
        'activeNodeId': activeNodeId,
        'activeProfileId': activeProfileId,
      };

  factory AppSettings.fromJson(Map<String, dynamic> json) {
    List<String> asList(Object? v) =>
        v is List ? v.map((e) => '$e').toList() : const <String>[];
    return AppSettings(
      localeChoice: _localeChoiceFromJson(json),
      themeMode: json['themeMode'] as String? ?? 'system',
      routingPreset: RoutingPreset.values.firstWhere(
        (e) => e.name == json['routingPreset'],
        orElse: () => RoutingPreset.bypassIran,
      ),
      customDirectDomains: asList(json['customDirectDomains']),
      customProxyDomains: asList(json['customProxyDomains']),
      customBlockDomains: asList(json['customBlockDomains']),
      splitTunnelApps: asList(json['splitTunnelApps']),
      autoPilot: json['autoPilot'] as bool? ?? false,
      warpEnabled: json['warpEnabled'] as bool? ?? false,
      warpMode: WarpMode.values.firstWhere(
        (e) => e.name == json['warpMode'],
        orElse: () => WarpMode.sensitive,
      ),
      warpDomains: asList(json['warpDomains']),
      warpRegistered: json['warpRegistered'] as bool? ?? false,
      gamingEnabled: json['gamingEnabled'] as bool? ?? false,
      jitterThresholdMs: (json['jitterThresholdMs'] as num?)?.toInt() ?? 30,
      aggressiveKeepalive: json['aggressiveKeepalive'] as bool? ?? true,
      gameAppsOnly: json['gameAppsOnly'] as bool? ?? false,
      subscriptionUpdateHours:
          (json['subscriptionUpdateHours'] as num?)?.toInt() ?? 12,
      killSwitch: json['killSwitch'] as bool? ?? false,
      windowsSystemProxy: json['windowsSystemProxy'] as bool? ?? false,
      autoFailover: json['autoFailover'] as bool? ?? false,
      activeNodeId: json['activeNodeId'] as String?,
      activeProfileId: json['activeProfileId'] as String?,
    );
  }
}

/// Migrates stored locale settings. Builds before the device-locale fix
/// defaulted to English and persisted 'en' whenever any setting changed,
/// so a legacy 'en' cannot be told apart from the old default and is
/// treated as "follow device" (the user can re-pick English explicitly,
/// which is then stored as a choice). A legacy 'fa' could only come
/// from an explicit pick, so it stays explicit.
String _localeChoiceFromJson(Map<String, dynamic> json) {
  final choice = json['localeChoice'] as String?;
  const supported = <String>{
    'system',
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
  };
  if (supported.contains(choice)) {
    return choice!;
  }
  final legacy = json['localeCode'] as String?;
  if (legacy == 'fa') return 'fa';
  return 'system';
}

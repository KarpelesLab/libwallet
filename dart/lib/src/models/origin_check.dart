import 'request_event.dart' show TxSignWarning;

/// How libwallet classifies a dApp origin.
enum OriginClassification {
  /// An exact origin of the trusted-dApp list (embedded, or as extended /
  /// replaced with `Web3Api.setTrustedOrigins`).
  trusted,

  /// Neither trusted nor resembling a trusted origin. Most sites.
  unknown,

  /// Resembles a trusted origin without being it (homograph, one edit away,
  /// the trusted host embedded in it, or the trusted brand on another site).
  lookalike,

  /// On the phishing denylist. `Web3:request` refuses such an origin before
  /// any prompt, so a connect request never carries this value.
  phishing;

  static OriginClassification parse(String? s) => switch (s) {
        'trusted' => OriginClassification.trusted,
        'lookalike' => OriginClassification.lookalike,
        'phishing' => OriginClassification.phishing,
        _ => OriginClassification.unknown,
      };
}

/// The trusted origin a lookalike resembles.
class OriginLookalike {
  final String origin;
  final String name;

  const OriginLookalike({required this.origin, required this.name});

  static OriginLookalike? fromJson(Object? j) {
    if (j is! Map) return null;
    return OriginLookalike(
      origin: j['origin'] as String? ?? '',
      name: j['name'] as String? ?? '',
    );
  }
}

/// What connecting to a site grants, for the connect prompt (WSC 4.2).
class ConnectDisclosure {
  /// The site sees the selected addresses (and so their balances and
  /// on-chain activity).
  final bool accountRead;

  /// The site may ask the user to sign messages.
  final bool requestSignatures;

  /// The site may ask the user to approve transactions.
  final bool requestTransactions;

  /// A ready-made sentence stating the above.
  final String text;

  const ConnectDisclosure({
    required this.accountRead,
    required this.requestSignatures,
    required this.requestTransactions,
    required this.text,
  });

  static ConnectDisclosure? fromJson(Object? j) {
    if (j is! Map) return null;
    return ConnectDisclosure(
      accountRead: j['accountRead'] == true,
      requestSignatures: j['requestSignatures'] == true,
      requestTransactions: j['requestTransactions'] == true,
      text: j['text'] as String? ?? '',
    );
  }
}

/// Result of `Web3Api.checkOrigin`.
class OriginCheck {
  /// Full ASCII origin (`scheme://host[:port]`, punycode host).
  final String origin;

  /// [origin] with the host's `xn--` labels decoded, for display.
  final String originUnicode;
  final String host;
  final String hostUnicode;
  final OriginClassification classification;

  /// Display name of a trusted origin.
  final String? knownName;
  final OriginLookalike? lookalikeOf;

  /// `blocklist` or `fuzzy` when on the phishing denylist.
  final String? phishingType;

  /// The denylist entry matched.
  final String? phishingMatch;

  /// https, or a loopback host.
  final bool secureContext;

  /// Whether `Web3:request` serves this origin (not phishing, and not an
  /// insecure origin without the opt-in).
  final bool allowed;
  final List<TxSignWarning> warnings;

  const OriginCheck({
    required this.origin,
    required this.originUnicode,
    required this.host,
    required this.hostUnicode,
    required this.classification,
    this.knownName,
    this.lookalikeOf,
    this.phishingType,
    this.phishingMatch,
    required this.secureContext,
    required this.allowed,
    this.warnings = const [],
  });

  bool get isTrusted => classification == OriginClassification.trusted;

  factory OriginCheck.fromJson(Map<String, dynamic> j) {
    final p = j['phishing'];
    return OriginCheck(
      origin: j['origin'] as String? ?? '',
      originUnicode: j['originUnicode'] as String? ?? '',
      host: j['host'] as String? ?? '',
      hostUnicode: j['hostUnicode'] as String? ?? '',
      classification: OriginClassification.parse(j['classification'] as String?),
      knownName: j['knownName'] as String?,
      lookalikeOf: OriginLookalike.fromJson(j['lookalikeOf']),
      phishingType: p is Map ? p['type'] as String? : null,
      phishingMatch: p is Map ? p['match'] as String? : null,
      secureContext: j['secureContext'] == true,
      allowed: j['allowed'] != false,
      warnings: originWarningsFromJson(j['warnings']),
    );
  }
}

/// One entry of the trusted-dApp list.
class TrustedOrigin {
  final String origin;
  final String name;

  const TrustedOrigin({required this.origin, required this.name});

  factory TrustedOrigin.fromJson(Map<String, dynamic> j) => TrustedOrigin(
        origin: j['origin'] as String? ?? '',
        name: j['name'] as String? ?? '',
      );

  Map<String, dynamic> toJson() => {'Origin': origin, 'Name': name};
}

/// Status of the loaded phishing denylist.
class PhishingListStatus {
  final bool loaded;
  final Object? version;
  final int blocklist;
  final int allowlist;
  final int fuzzylist;
  final int tolerance;

  /// Blocklist entries with a path (`host/path`), which an origin cannot
  /// match and are therefore not used.
  final int skippedPathEntries;

  const PhishingListStatus({
    required this.loaded,
    this.version,
    this.blocklist = 0,
    this.allowlist = 0,
    this.fuzzylist = 0,
    this.tolerance = 0,
    this.skippedPathEntries = 0,
  });

  factory PhishingListStatus.fromJson(Map<String, dynamic> j) =>
      PhishingListStatus(
        loaded: j['loaded'] == true,
        version: j['version'],
        blocklist: (j['blocklist'] as num?)?.toInt() ?? 0,
        allowlist: (j['allowlist'] as num?)?.toInt() ?? 0,
        fuzzylist: (j['fuzzylist'] as num?)?.toInt() ?? 0,
        tolerance: (j['tolerance'] as num?)?.toInt() ?? 0,
        skippedPathEntries: (j['skippedPathEntries'] as num?)?.toInt() ?? 0,
      );
}

/// Parse an `originWarnings` / `warnings` list.
List<TxSignWarning> originWarningsFromJson(Object? list) {
  if (list is! List) return const [];
  return list
      .whereType<Map>()
      .map((e) => TxSignWarning.fromJson(Map<String, dynamic>.from(e)))
      .toList();
}

import 'transaction_simulation.dart' show Warning;

/// A known address the checked recipient resembles (possible address
/// poisoning): the two share at least 3 leading and 3 trailing characters
/// of the address body (7 or more in total) but are different addresses.
class RecipientLookalike {
  /// The known address it resembles.
  final String address;

  /// Where that address is known from: `contact`, `sent` (a past send of
  /// this wallet) or `account` (one of the wallet's own accounts).
  final String source;

  /// Contact or account id, when [source] is `contact` / `account`.
  final String? id;

  /// Contact or account name, when known.
  final String? name;

  /// Characters matched at the start / end of the address body.
  final int prefixMatch;
  final int suffixMatch;

  const RecipientLookalike({
    required this.address,
    required this.source,
    this.id,
    this.name,
    this.prefixMatch = 0,
    this.suffixMatch = 0,
  });

  factory RecipientLookalike.fromJson(Map<String, dynamic> json) =>
      RecipientLookalike(
        address: (json['address'] as String?) ?? '',
        source: (json['source'] as String?) ?? '',
        id: json['id'] as String?,
        name: json['name'] as String?,
        prefixMatch: (json['prefixMatch'] as num?)?.toInt() ?? 0,
        suffixMatch: (json['suffixMatch'] as num?)?.toInt() ?? 0,
      );
}

/// Result of `Recipient:check`.
class RecipientCheck {
  /// The address in canonical form (lowercase for EVM and bech32).
  final String address;

  /// `evm`, `bitcoin`, `solana` or `tron`.
  final String chain;

  /// The address is a saved contact ([contactName] / [contactId]).
  final bool isContact;
  final String? contactId;
  final String? contactName;

  /// The address is one of this wallet's own accounts.
  final bool isOwnAccount;

  /// Times the given account (or any account, when none was given) sent to
  /// this address, from the stored transaction history.
  final int sentCount;

  /// Any account of this wallet sent here before.
  final bool sentBefore;

  /// RFC 3339 time of the last such send, if any.
  final String? lastSent;

  /// Neither a contact, an own account, nor a past recipient.
  final bool firstTime;

  /// Known addresses this one resembles. Non-empty means possible address
  /// poisoning: make the user compare the whole address.
  final List<RecipientLookalike> lookalikes;

  /// On the host-managed denylist ([denylistLabel] says why, if set).
  final bool denylisted;
  final String? denylistLabel;

  /// Whether past sends were looked up. False in the browser build, which
  /// stores no transaction history: there [sentCount] is always 0.
  final bool historyCovered;

  /// The same advisories `Transaction:simulate` reports for this recipient:
  /// `recipient_denylisted` (block), `recipient_lookalike` (warn),
  /// `recipient_first_time` (info).
  final List<Warning> warnings;

  const RecipientCheck({
    required this.address,
    required this.chain,
    this.isContact = false,
    this.contactId,
    this.contactName,
    this.isOwnAccount = false,
    this.sentCount = 0,
    this.sentBefore = false,
    this.lastSent,
    this.firstTime = false,
    this.lookalikes = const [],
    this.denylisted = false,
    this.denylistLabel,
    this.historyCovered = false,
    this.warnings = const [],
  });

  bool get isLookalike => lookalikes.isNotEmpty;

  factory RecipientCheck.fromJson(Map<String, dynamic> json) {
    final contact = json['contact'] as Map<String, dynamic>?;
    return RecipientCheck(
      address: (json['address'] as String?) ?? '',
      chain: (json['chain'] as String?) ?? '',
      isContact: (json['isContact'] as bool?) ?? false,
      contactId: contact?['id'] as String?,
      contactName: contact?['name'] as String?,
      isOwnAccount: (json['isOwnAccount'] as bool?) ?? false,
      sentCount: (json['sentCount'] as num?)?.toInt() ?? 0,
      sentBefore: (json['sentBefore'] as bool?) ?? false,
      lastSent: json['lastSent'] as String?,
      firstTime: (json['firstTime'] as bool?) ?? false,
      lookalikes: ((json['lookalikes'] as List?) ?? const [])
          .map((e) => RecipientLookalike.fromJson(e as Map<String, dynamic>))
          .toList(),
      denylisted: (json['denylisted'] as bool?) ?? false,
      denylistLabel: json['denylistLabel'] as String?,
      historyCovered: (json['historyCovered'] as bool?) ?? false,
      warnings: ((json['warnings'] as List?) ?? const [])
          .map((e) => Warning.fromJson(e as Map<String, dynamic>))
          .toList(),
    );
  }
}

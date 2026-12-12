/// Result of resolving an ENS or SNS name to a blockchain address
/// (`Names:resolve`, which replies `{name, address}`).
class NameResolution {
  /// The name as it was resolved: trimmed, lowercased and normalized (e.g.
  /// `vitalik.eth`). Show this, not what was typed.
  final String name;

  /// The resolved on-chain address.
  final String address;

  final String? _network;

  const NameResolution({
    required this.name,
    required this.address,
    String? network,
  }) : _network = network;

  /// The network family: `solana` (SNS, `.sol` names) or `ethereum` (ENS).
  /// Not part of the `Names:resolve` reply: derived from [name].
  String get network =>
      _network ?? (name.endsWith('.sol') ? 'solana' : 'ethereum');

  factory NameResolution.fromJson(Map<String, dynamic> json) {
    return NameResolution(
      name: json['name'] as String,
      address: json['address'] as String,
      network: json['network'] as String?,
    );
  }
}

/// Result of a reverse lookup (`Names:reverse`): the primary name of an
/// address, verified by resolving it forward to the same address.
class ReverseName {
  /// The address looked up (lowercase for EVM).
  final String address;

  /// `evm` (ENS) or `solana` (SNS).
  final String chain;

  /// The verified primary name, or null.
  final String? name;

  /// `verified` (then [name] is set), `none` (no primary name) or
  /// `unverified` (a reverse record names something that does not resolve
  /// back to this address; that name is withheld, never show it).
  final String status;

  const ReverseName({
    required this.address,
    required this.chain,
    required this.name,
    required this.status,
  });

  bool get isVerified => status == 'verified' && name != null;

  factory ReverseName.fromJson(Map<String, dynamic> json) => ReverseName(
    address: (json['address'] as String?) ?? '',
    chain: (json['chain'] as String?) ?? '',
    name: json['name'] as String?,
    status: (json['status'] as String?) ?? 'none',
  );
}

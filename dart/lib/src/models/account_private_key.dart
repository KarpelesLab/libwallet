/// One account's private key, as returned by `AccountApi.exportPrivateKey`.
/// Treat [privateKey] as highly sensitive: show it once, never log or
/// persist it.
class AccountPrivateKey {
  /// `'ed25519'` (Solana) or `'secp256k1'` (Ethereum, Tron).
  final String curve;

  /// The private key, encoded per [format].
  final String privateKey;

  /// Encoding of [privateKey]:
  /// - `'keypair'` — Solana, base58 `seed ‖ pubkey`: the form Phantom /
  ///   Solflare import;
  /// - `'hex'` — 32 bytes as hex: `0x`-prefixed for Ethereum (the form
  ///   MetaMask imports), bare for Tron (the form TronLink imports).
  final String format;

  /// The account's address, which [privateKey] controls.
  final String address;

  /// The account's derivation path within the seed wallet.
  final String path;

  const AccountPrivateKey({
    required this.curve,
    required this.privateKey,
    required this.format,
    required this.address,
    required this.path,
  });

  factory AccountPrivateKey.fromJson(Map<String, dynamic> json) =>
      AccountPrivateKey(
        curve: json['curve'] as String? ?? '',
        privateKey: json['privateKey'] as String,
        format: json['format'] as String? ?? '',
        address: json['address'] as String? ?? '',
        path: json['path'] as String? ?? '',
      );
}

/// What `WalletApi.inspectPrivateKey` found in a private key. Nothing is
/// stored. [key] is set only when asked for (`returnKey: true`) and is as
/// sensitive as the input: never log or persist it.
class PrivateKeyInspection {
  /// What the input looked like: `'hex'`, `'wif'`, `'keystore'`,
  /// `'json-array'`, `'base64'`, `'base58'` or `'solana-keypair'`.
  final String format;

  /// How its bytes were encoded (`'hex'`, `'base58'`, `'base64'`, `'json'`,
  /// `'wif'`, `'keystore'`); pass it back as `encoding` to import exactly
  /// this reading.
  final String encoding;

  /// The curve this reading uses: `'secp256k1'` (EVM / Bitcoin) or
  /// `'ed25519'` (Solana).
  final String curve;

  /// Every curve the input could be.
  final List<String> curves;

  /// More than one valid reading (e.g. 32-byte hex is a secp256k1 key, an
  /// Ed25519 seed and an Ed25519 scalar): let the user choose.
  final bool ambiguous;

  /// `'scalar'` or `'seed'` (Ed25519 seed, as Solana wallets export).
  final String? keyType;

  /// An encrypted keystore given without its password: nothing decoded yet.
  final bool needsPassword;

  /// WIF only: whether it was marked compressed. The imported wallet always
  /// signs with the compressed key, so Bitcoin held at the uncompressed
  /// address ([addresses] `BitcoinP2PKHUncompressed`) is not reachable from
  /// it; the EVM address is unaffected.
  final bool? compressed;

  /// Electrum script prefix of a WIF (`'p2pkh'`, `'p2wpkh'`, `'p2wpkh-p2sh'`).
  final String? scriptType;

  /// The address a keystore file claims (unauthenticated before decryption).
  final String? claimedAddress;

  /// The addresses this reading leads to: `EVM`, `BitcoinP2WPKH`,
  /// `BitcoinP2SHP2WPKH`, `BitcoinP2PKH` (+ `BitcoinP2PKHUncompressed`) for
  /// secp256k1, `Solana` for ed25519.
  final Map<String, String> addresses;

  /// Every valid reading (`Curve`, `Format`, `Encoding`, `KeyType`,
  /// `Addresses`), preferred first.
  final List<Map<String, dynamic>> candidates;

  /// Canonical hex of the key (a keystore's decrypted key); only with
  /// `returnKey: true`.
  final String? key;

  const PrivateKeyInspection({
    required this.format,
    required this.encoding,
    required this.curve,
    required this.curves,
    required this.ambiguous,
    this.keyType,
    required this.needsPassword,
    this.compressed,
    this.scriptType,
    this.claimedAddress,
    required this.addresses,
    required this.candidates,
    this.key,
  });

  factory PrivateKeyInspection.fromJson(Map<String, dynamic> json) =>
      PrivateKeyInspection(
        format: json['Format'] as String? ?? '',
        encoding: json['Encoding'] as String? ?? '',
        curve: json['Curve'] as String? ?? '',
        curves: ((json['Curves'] as List?) ?? const [])
            .map((e) => e as String)
            .toList(),
        ambiguous: json['Ambiguous'] as bool? ?? false,
        keyType: json['KeyType'] as String?,
        needsPassword: json['NeedsPassword'] as bool? ?? false,
        compressed: json['Compressed'] as bool?,
        scriptType: json['ScriptType'] as String?,
        claimedAddress: json['ClaimedAddress'] as String?,
        addresses: Map<String, dynamic>.from(
                (json['Addresses'] as Map?) ?? const {})
            .map((k, v) => MapEntry(k, v as String)),
        candidates: ((json['Candidates'] as List?) ?? const [])
            .map((e) => Map<String, dynamic>.from(e as Map))
            .toList(),
        key: json['Key'] as String?,
      );
}

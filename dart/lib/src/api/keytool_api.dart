import '../client/transport.dart';

/// KeyTool: a memory-only key workbench. Import keys in many formats, see
/// every address they control, export them, and sign or verify messages.
///
/// ```dart
/// final session = await client.keyTool.open();
/// try {
///   final r = await session.importPrivateKey(pastedKey);
///   if (r.ambiguous) {
///     // Ask the user which reading they meant, then import again with
///     // curve / encoding / format set from the chosen candidate.
///   }
///   for (final key in await session.list()) {
///     print('${key.label}: ${key.addresses}');
///   }
/// } finally {
///   await session.close();
/// }
/// ```
///
/// **Nothing touches storage.** Keys live in the libwallet process's memory
/// under the session until [KeyToolSession.close] (or [KeyToolSession.remove]
/// for one key), or until the process ends; their secrets are wiped then.
/// No database row, no file, no log. Only [KeyToolSession.export] returns
/// secret material, and only when called.
///
/// See `docs/keytool.md`.
class KeyToolApi {
  final Transport _conn;

  KeyToolApi(this._conn);

  /// Open an empty session.
  Future<KeyToolSession> open() async {
    final data = Map<String, dynamic>.from(
        await _conn.request('KeyTool:open', 'POST', const {}) as Map);
    return KeyToolSession._(_conn, data['Session'] as String);
  }

  /// Check a signature (no session needed). [scheme]: `evm`, `bitcoin`,
  /// `bip322` or `solana`. [messageEncoding]: `utf8` (default), `hex` or
  /// `base64`. [chain]: the Bitcoin-family chain (inferred from the address
  /// when omitted).
  Future<KeyToolVerification> verifyMessage({
    required String scheme,
    required String message,
    required String signature,
    required String address,
    String? messageEncoding,
    String? chain,
  }) async {
    final data = await _conn.request('KeyTool:verifyMessage', 'POST', {
      'Scheme': scheme,
      'Message': message,
      'Signature': signature,
      'Address': address,
      if (messageEncoding != null) 'MessageEncoding': messageEncoding,
      if (chain != null) 'Chain': chain,
    });
    return KeyToolVerification.fromJson(Map<String, dynamic>.from(data as Map));
  }
}

/// An open KeyTool session.
class KeyToolSession {
  final Transport _conn;

  /// The session id. Unguessable; keep it in memory only.
  final String id;

  KeyToolSession._(this._conn, this.id);

  Future<Map<String, dynamic>> _call(String action, Map<String, dynamic> params) async =>
      Map<String, dynamic>.from(
          await _conn.request('KeyTool:$action', 'POST', {'Session': id, ...params}) as Map);

  /// Import a raw private key in any format `WalletApi.inspectPrivateKey`
  /// reads (hex, WIF incl. Electrum prefixes, base58, base64, JSON array,
  /// Solana keypair, Ethereum keystore with [password]). [curve]
  /// (`secp256k1` / `ed25519`), [encoding] and [format] (`seed` / `scalar`)
  /// pick a reading; when several remain nothing is imported and
  /// [KeyToolImport.ambiguous] lists them.
  Future<KeyToolImport> importPrivateKey(
    String key, {
    String? curve,
    String? encoding,
    String? format,
    String? password,
    String? label,
  }) async =>
      KeyToolImport.fromJson(await _call('import', {
        'Type': 'privateKey',
        'Key': key,
        if (curve != null) 'Curve': curve,
        if (encoding != null) 'Encoding': encoding,
        if (format != null) 'Format': format,
        if (password != null) 'Password': password,
        if (label != null) 'Label': label,
      }));

  /// Import keys from a BIP-39 [mnemonic]: one per path in [paths] (each a
  /// path string, or `{'Path': …, 'Curve': …, 'Label': …}`), or with no
  /// paths the standard set (BIP-84/86/49/44 Bitcoin, EVM, Tron, Solana) at
  /// address [index].
  Future<KeyToolImport> importMnemonic(
    String mnemonic, {
    String passphrase = '',
    List<Object>? paths,
    int? index,
    String? label,
  }) async =>
      KeyToolImport.fromJson(await _call('import', {
        'Type': 'mnemonic',
        'Mnemonic': mnemonic,
        if (passphrase.isNotEmpty) 'Passphrase': passphrase,
        if (paths != null) 'Paths': paths,
        if (index != null) 'Index': index,
        if (label != null) 'Label': label,
      }));

  /// Import keys below an extended private key (xprv, tprv, yprv, zprv,
  /// uprv, vprv): one per path relative to it (`0/5`, `m/0/5`); with no
  /// paths, the key itself.
  Future<KeyToolImport> importExtendedKey(String key, {List<String>? paths, String? label}) async =>
      KeyToolImport.fromJson(await _call('import', {
        'Type': 'xprv',
        'Key': key,
        if (paths != null) 'Paths': paths,
        if (label != null) 'Label': label,
      }));

  /// A fresh key from the OS RNG (`secp256k1` or `ed25519`). It lives only
  /// in this session: [export] it to keep it.
  Future<KeyToolKey> generate(String curve, {String? label}) async {
    final data = await _call('generate', {'Curve': curve, if (label != null) 'Label': label});
    return KeyToolKey.fromJson(Map<String, dynamic>.from(data['Key'] as Map));
  }

  /// The held keys.
  Future<List<KeyToolKey>> list() async {
    final data = await _call('list', const {});
    return (data['Keys'] as List).map((k) => KeyToolKey.fromJson(Map<String, dynamic>.from(k as Map))).toList();
  }

  /// Every address of each key (or of [key]), optionally only on [chains].
  Future<Map<String, List<KeyToolAddress>>> addresses({String? key, List<String>? chains}) async {
    final data = await _call('addresses', {if (key != null) 'Key': key, if (chains != null) 'Chains': chains});
    return {
      for (final k in data['Keys'] as List)
        (k as Map)['Id'] as String: (k['Addresses'] as List)
            .map((a) => KeyToolAddress.fromJson(Map<String, dynamic>.from(a as Map)))
            .toList(),
    };
  }

  /// Which held key owns [address], a [script] (hex scriptPubKey) or a
  /// [publicKey] (hex). Null when none does.
  Future<String?> lookup({String? address, String? script, String? publicKey}) async {
    final data = await _call('lookup', {
      if (address != null) 'Address': address,
      if (script != null) 'Script': script,
      if (publicKey != null) 'PublicKey': publicKey,
    });
    return data['Found'] == true ? data['Key'] as String : null;
  }

  Future<KeyToolKey> setLabel(String key, String label) async =>
      KeyToolKey.fromJson(await _call('setLabel', {'Key': key, 'Label': label}));

  /// Forget one key; its secret is wiped.
  Future<bool> remove(String key) async => (await _call('remove', {'Key': key}))['Removed'] == true;

  /// The key's secret in [format]: `hex`, `wif`, `solana`, `solana-json` or
  /// `keystore` (with [password]; [scryptN] lowers the cost from 2^18).
  /// WIF options: [compressed], [chain] (version byte of `bitcoin`,
  /// `bitcoin-testnet`, `litecoin`, …), [scriptType] (Electrum prefix).
  /// Treat the result like the key itself.
  Future<String> export(
    String key, {
    required String format,
    bool? compressed,
    String? chain,
    String? scriptType,
    String? password,
    int? scryptN,
  }) async {
    final data = await _call('export', {
      'Key': key,
      'Format': format,
      if (compressed != null) 'Compressed': compressed,
      if (chain != null) 'Chain': chain,
      if (scriptType != null) 'ScriptType': scriptType,
      if (password != null) 'Password': password,
      if (scryptN != null) 'ScryptN': scryptN,
    });
    return data['Key'] as String;
  }

  /// Sign [message] with [key], or with the key behind [address] (which also
  /// picks the chain and address type). [scheme]: `evm`, `bitcoin`, `bip322`
  /// or `solana`.
  Future<KeyToolSignature> signMessage({
    required String scheme,
    required String message,
    String? key,
    String? address,
    String? messageEncoding,
    String? chain,
    String? kind,
  }) async =>
      KeyToolSignature.fromJson(await _call('signMessage', {
        'Scheme': scheme,
        'Message': message,
        if (key != null) 'Key': key,
        if (address != null) 'Address': address,
        if (messageEncoding != null) 'MessageEncoding': messageEncoding,
        if (chain != null) 'Chain': chain,
        if (kind != null) 'Kind': kind,
      }));

  /// Close the session: every key's secret is wiped.
  Future<bool> close() async =>
      (Map<String, dynamic>.from(await _conn.request('KeyTool:close', 'POST', {'Session': id}) as Map))['Closed'] == true;
}

/// A held key (public information only).
class KeyToolKey {
  final String id;
  final String label;

  /// `secp256k1` or `ed25519`.
  final String curve;

  /// `scalar`, or `seed` for an ed25519 seed.
  final String keyType;

  /// Hex: compressed secp256k1, or ed25519.
  final String publicKey;

  /// `false` for an uncompressed WIF, `true` when known compressed, null
  /// when the format didn't say.
  final bool? compressed;

  /// `privateKey`, `mnemonic`, `xprv` or `generated`.
  final String sourceType;
  final String sourceFormat;
  final String? path;

  /// The address the source says the key is for (`chain:kind`).
  final String? hint;

  /// Main addresses: `evm`, `tron`, `bitcoin:p2wpkh`, `bitcoin:p2tr`, … or
  /// `solana`.
  final Map<String, String> addresses;

  const KeyToolKey({
    required this.id,
    required this.label,
    required this.curve,
    required this.keyType,
    required this.publicKey,
    required this.compressed,
    required this.sourceType,
    required this.sourceFormat,
    required this.path,
    required this.hint,
    required this.addresses,
  });

  factory KeyToolKey.fromJson(Map<String, dynamic> json) {
    final source = Map<String, dynamic>.from(json['Source'] as Map);
    return KeyToolKey(
      id: json['Id'] as String,
      label: json['Label'] as String,
      curve: json['Curve'] as String,
      keyType: json['KeyType'] as String,
      publicKey: json['PublicKey'] as String,
      compressed: json['Compressed'] as bool?,
      sourceType: source['Type'] as String,
      sourceFormat: source['Format'] as String,
      path: source['Path'] as String?,
      hint: source['Hint'] as String?,
      addresses: Map<String, String>.from(json['Addresses'] as Map),
    );
  }
}

/// One address of a held key.
class KeyToolAddress {
  /// `bitcoin`, `bitcoin-testnet`, `litecoin`, `dogecoin`, `bitcoin-cash`,
  /// `monacoin`, `zcash`, `evm`, `tron` or `solana`.
  final String chain;

  /// `p2pkh`, `p2pukh`, `p2wpkh`, `p2sh:p2wpkh`, `p2tr`, `evm`, `tron` or
  /// `solana`.
  final String kind;
  final String label;
  final String address;

  /// The scriptPubKey as hex (Bitcoin-family only).
  final String? script;

  const KeyToolAddress({required this.chain, required this.kind, required this.label, required this.address, this.script});

  factory KeyToolAddress.fromJson(Map<String, dynamic> json) => KeyToolAddress(
        chain: json['Chain'] as String,
        kind: json['Kind'] as String,
        label: json['Label'] as String,
        address: json['Address'] as String,
        script: json['Script'] as String?,
      );
}

/// What an import did.
class KeyToolImport {
  /// The imported (or already held) keys.
  final List<KeyToolKey> keys;

  /// Ids of keys new to the session, and of keys it already held.
  final List<String> added;
  final List<String> existing;

  /// Several readings fit: nothing was imported. Each candidate is
  /// `{Curve, Format, Encoding, KeyType, Addresses}`.
  final bool ambiguous;
  final List<Map<String, dynamic>> candidates;

  /// A keystore was given without its password.
  final bool needsPassword;
  final String? claimedAddress;

  const KeyToolImport({
    required this.keys,
    required this.added,
    required this.existing,
    required this.ambiguous,
    required this.candidates,
    required this.needsPassword,
    required this.claimedAddress,
  });

  factory KeyToolImport.fromJson(Map<String, dynamic> json) => KeyToolImport(
        keys: (json['Keys'] as List).map((k) => KeyToolKey.fromJson(Map<String, dynamic>.from(k as Map))).toList(),
        added: List<String>.from((json['Added'] as List?) ?? const []),
        existing: List<String>.from((json['Existing'] as List?) ?? const []),
        ambiguous: json['Ambiguous'] == true,
        candidates: ((json['Candidates'] as List?) ?? const []).map((c) => Map<String, dynamic>.from(c as Map)).toList(),
        needsPassword: json['NeedsPassword'] == true,
        claimedAddress: json['ClaimedAddress'] as String?,
      );
}

/// A message signature.
class KeyToolSignature {
  final String scheme;
  final String signature;
  final String address;
  final String key;

  const KeyToolSignature({required this.scheme, required this.signature, required this.address, required this.key});

  factory KeyToolSignature.fromJson(Map<String, dynamic> json) => KeyToolSignature(
        scheme: json['Scheme'] as String,
        signature: json['Signature'] as String,
        address: json['Address'] as String,
        key: json['Key'] as String,
      );
}

/// A verification result.
class KeyToolVerification {
  final bool valid;
  final String scheme;
  final String address;

  /// EVM: the address the signature recovers to.
  final String? signer;

  const KeyToolVerification({required this.valid, required this.scheme, required this.address, this.signer});

  factory KeyToolVerification.fromJson(Map<String, dynamic> json) => KeyToolVerification(
        valid: json['Valid'] == true,
        scheme: json['Scheme'] as String,
        address: json['Address'] as String,
        signer: json['Signer'] as String?,
      );
}

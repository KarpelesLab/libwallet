import 'package:atonline_api/atonline_api.dart' show AtOnline;

import '../client/transport.dart';
import '../client/response.dart';
import 'vault_api.dart' show VaultPolicy;
import '../models/device_transfer.dart';
import '../models/key_description.dart';
import '../models/probe_activity.dart';
import '../models/wallet.dart';
import '../models/wallet_backup.dart';
import '../models/private_key_inspection.dart';
import '../models/wallet_secret.dart';

export '../models/device_transfer.dart';
export '../models/probe_activity.dart';

/// Wallet CRUD, backup, restore, reshare, and multi-create operations.
class WalletApi {
  final Transport _conn;

  WalletApi(this._conn);

  /// List all wallets.
  Future<List<Wallet>> list() async {
    final data = await _conn.request('Wallet', 'GET');
    if (data == null) return [];
    return (data as List)
        .map((e) => Wallet.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  /// Get a wallet by ID.
  Future<Wallet> get(String id) async {
    final data = await _conn.request('Wallet/$id', 'GET');
    return Wallet.fromJson(data as Map<String, dynamic>);
  }

  /// Create a new wallet. Yields progress updates, then the created wallet.
  Stream<ProgressOr<Wallet>> create({
    required String name,
    required List<KeyDescription> keys,
    String? curve,
  }) async* {
    final stream = _conn.send('Wallet', 'POST', {
      'Name': name,
      'Keys': keys.map((k) => k.toJson()).toList(),
      if (curve != null) 'Curve': curve,
    });
    await for (final resp in stream) {
      if (resp.isError) throw LibwalletException.fromResponse(resp);
      if (resp.isProgress) {
        final d = resp.data as Map<String, dynamic>;
        yield Progress((d['progress'] as num?)?.toDouble() ?? 0.0);
      } else {
        yield Complete(Wallet.fromJson(resp.data as Map<String, dynamic>));
      }
    }
  }

  /// Create both secp256k1 and ed25519 wallets in one call.
  Stream<ProgressOr<Map<String, Wallet>>> multiCreate({
    required String name,
    required List<KeyDescription> keys,
  }) async* {
    final stream = _conn.send('Wallet:multiCreate', 'POST', {
      'Name': name,
      'Keys': keys.map((k) => k.toJson()).toList(),
    });
    await for (final resp in stream) {
      if (resp.isError) throw LibwalletException.fromResponse(resp);
      if (resp.isProgress) {
        final d = resp.data as Map<String, dynamic>;
        yield Progress((d['progress'] as num?)?.toDouble() ?? 0.0);
      } else {
        final d = resp.data as Map<String, dynamic>;
        yield Complete({
          'secp256k1': Wallet.fromJson(d['secp256k1'] as Map<String, dynamic>),
          'ed25519': Wallet.fromJson(d['ed25519'] as Map<String, dynamic>),
        });
      }
    }
  }

  /// Update a wallet's name.
  Future<Wallet> update(String id, {required String name}) async {
    final data = await _conn.request('Wallet/$id', 'PATCH', {'Name': name});
    return Wallet.fromJson(data as Map<String, dynamic>);
  }

  /// Delete a wallet and all associated data.
  Future<void> delete(String id) async {
    await _conn.request('Wallet/$id', 'DELETE');
  }

  /// Get a wallet backup. Returns one entry per wallet; each entry contains
  /// a suggested filename and base64url-encoded encrypted payload. Pass the
  /// entries (as a list of `{filename, data}` maps) back to [restore] to
  /// restore a wallet.
  ///
  /// **The device share is deliberately NOT included.** A `Wallet:backup`
  /// blob is safe to store in iCloud / Drive / a flash drive — its three
  /// encrypted key shares are still useless without one of (a) the device
  /// share private key (held in your platform keystore), (b) a successful
  /// `RemoteKey` authentication against the WalletSign backend, or
  /// (c) the user's wallet password. Restoring on a fresh device leaves
  /// the device share unreachable; the host is expected to mint a fresh
  /// device share and call [reshare] to rotate the committee onto it.
  /// See `doc/device_share.md` for the full restore-and-rotate flow plus
  /// the narrow case where bundling the device share alongside the
  /// backup (an opt-in user-driven device-transfer export) is OK.
  Future<List<WalletBackupEntry>> backup(String walletId) async {
    final data = await _conn.request('Wallet/$walletId:backup', 'GET');
    if (data == null) return [];
    return (data as List)
        .map((e) => WalletBackupEntry.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  /// Restore wallets from backup files.
  ///
  /// Backups made by libwallet 0.5.4+ also carry the wallet's accounts
  /// (type, derivation index and path, name): restoring recreates every one
  /// of them, so the host doesn't recreate index 0 itself. Older backups
  /// restore the wallet alone. Restoring over a wallet that is already
  /// present only adds its missing accounts.
  ///
  /// After this call returns, the wallet's encrypted key shares are back
  /// in libwallet's local store but the device share's private key isn't
  /// — `Wallet:backup` excludes it by design (see [backup]). On a fresh
  /// device the host MUST mint a new device share via
  /// `client.storeKeys.create()` and call [reshare] to rotate the
  /// committee onto it BEFORE offering any signing UI. The wallet's
  /// public key / address survives the reshare, so on-chain funds stay
  /// at the same address. Skipping this step leaves the user with a
  /// wallet that can read but can't sign. Full flow in
  /// `doc/device_share.md`.
  Future<Map<String, dynamic>> restore(
      List<Map<String, String>> files) async {
    final data = await _conn.request('Wallet:restore', 'POST', {
      'files': files,
    });
    return data as Map<String, dynamic>;
  }

  /// Open a device-to-device transfer session for [walletId]. The old
  /// device (where the wallet lives) calls this, paints the returned
  /// [DeviceTransferSession.pairingCode] as a QR code, and the user
  /// scans it on the new device which then calls [importFromDevice].
  ///
  /// The pairing code is opaque — treat it as a single string,
  /// don't try to parse it. It encodes a 5-minute single-use
  /// session; an attacker who reads the QR before the new device
  /// scans can still attempt a request, but the user is shown a
  /// confirmation prompt on the OLD device before the payload is
  /// released, so a misdirected scan can be denied.
  ///
  /// Subscribe to the `wallet:transfer:pair_received` event on the
  /// host to know when the new device has connected — the event
  /// payload carries `sid`, `wallet_id`, `peer_spot_id`, and an
  /// optional `peer_fingerprint`. Then run your biometric prompt,
  /// read the device share's private key from your platform
  /// keystore, and call [exportToDeviceConfirm] with the resulting
  /// [DeviceShareEntry] list. The host MUST call either
  /// [exportToDeviceConfirm] or [exportToDeviceCancel] within
  /// 90 s of the pair-received event; the handler times out after
  /// that.
  ///
  /// Full flow documented in `doc/device_share.md` (the "device
  /// transfer" section).
  ///
  /// Throws `local_offline` (as of 0.4.48) when this device's Spot
  /// client hasn't completed its broker handshake within 15 s. Means
  /// the source can't be reached by the receiver, so painting a QR
  /// would just produce a 2-minute hang for the new device. Use
  /// `client.spot.status()` beforehand to diagnose, or retry after
  /// a network change.
  Future<DeviceTransferSession> exportToDevice(String walletId) async {
    final data = await _conn.request(
      'Wallet/$walletId:exportToDevice',
      'POST',
      {'WalletId': walletId},
    );
    return DeviceTransferSession.fromJson(
        Map<String, dynamic>.from(data as Map));
  }

  /// Approve a pending device transfer started by [exportToDevice].
  /// Pass the [sid] from the [DeviceTransferSession] you opened and
  /// the device shares you just read from your platform keystore
  /// (one [DeviceShareEntry] per StoreKey-typed share on the wallet).
  ///
  /// After this call returns, libwallet seals and ships the wallet
  /// JSON + device-share bytes to the new device over Spot. The
  /// session is single-use — the second call returns
  /// `bad_request`.
  Future<void> exportToDeviceConfirm({
    required String sid,
    required List<DeviceShareEntry> deviceShares,
  }) async {
    await _conn.request('Wallet:exportToDeviceConfirm', 'POST', {
      'Sid': sid,
      'DeviceShares': deviceShares.map((d) => d.toJson()).toList(),
    });
  }

  /// Cancel a pending device-transfer session opened by
  /// [exportToDevice]. Safe to call at any point — the new device
  /// will receive a `declined` error on its waiting [importFromDevice]
  /// call. Idempotent.
  Future<void> exportToDeviceCancel(String sid) async {
    await _conn.request('Wallet:exportToDeviceCancel', 'POST', {
      'Sid': sid,
    });
  }

  /// Drive the new device's side of a device-to-device transfer.
  /// [pairingCode] is the opaque string scanned from the QR painted
  /// by the old device's [exportToDevice] call. This method blocks
  /// for up to ~2 minutes: it sends the pair request to the old
  /// device over Spot, the old device prompts its user to confirm,
  /// and on approval ships back the encrypted payload.
  ///
  /// On success the wallet has already been written to libwallet's
  /// local store (same path `Wallet:restore` uses, so the same
  /// `wallet:restored` host event fires). The host's only remaining
  /// job is to write each [DeviceShareEntry.privateKey] into the
  /// platform keystore BEFORE the next `unlock(password)` call —
  /// the keys are returned base64url-encoded and match the
  /// `private` field shape `StoreKey:create` produces.
  ///
  /// Throws on each closed error code the wire contract defines:
  /// `url_malformed` (bad pairing code), `token_invalid`,
  /// `token_expired`, `declined` (user said no), `timeout`,
  /// `bad_request`, `session_not_found`, `peer_unreachable` (Spot
  /// couldn't reach the old device, OR this device's own Spot
  /// failed to come online — the import path currently coalesces
  /// both onto this code). Map these to typed exceptions in your UI
  /// layer the way ClawdWallet pairing already does.
  ///
  /// Pass [vaultPolicy] (and [vaultBackend] / [vaultPassword]) to have
  /// libwallet store the received device shares in the vault instead: each
  /// returned [DeviceShareEntry] then carries a [DeviceShareEntry.vaultEntry]
  /// and no key, and there is nothing for the host to store.
  Future<DeviceTransferImportResult> importFromDevice(
    String pairingCode, {
    VaultPolicy? vaultPolicy,
    String vaultBackend = 'secure',
    String? vaultPassword,
  }) async {
    final data = await _conn.request('Wallet:importFromDevice', 'POST', {
      'PairingCode': pairingCode,
      if (vaultPolicy != null)
        'Vault': {
          'Backend': vaultBackend,
          'Policy': vaultPolicy.toJson(),
          if (vaultPassword != null) 'Password': vaultPassword,
        },
    });
    return DeviceTransferImportResult.fromJson(
        Map<String, dynamic>.from(data as Map));
  }

  /// Import an existing private key as a 1-of-1 wallet.
  ///
  /// The wallet is signable immediately. Promote it to a normal multi-share
  /// TSS wallet later via [promote] when the user wants MPC security —
  /// the address survives the upgrade. Use [inspectPrivateKey] first to show
  /// the user what the key is and which addresses it leads to.
  ///
  /// - [privateKey]: for `secp256k1`, 32 bytes as hex (`0x` optional),
  ///   base64 / base64url or a JSON byte array; a Bitcoin-family WIF,
  ///   optionally with an Electrum script prefix (`p2wpkh:…`); or an
  ///   Ethereum v3 keystore JSON with [password]. A key of 0 or ≥ the curve
  ///   order is refused. For `ed25519` (Solana), the standard wallet exports
  ///   are accepted as-is: a 64-byte keypair as base58 (Phantom / Solflare
  ///   "export private key"), a solana-keygen `id.json` byte array, hex or
  ///   base64 — the embedded public key is checked against the secret, so the
  ///   resulting address is the one the source wallet showed. A 32-byte
  ///   base58, base64 or byte-array key is a seed. A 32-byte **hex** string
  ///   stays the raw Ed25519 secret scalar (historic behaviour) unless
  ///   [format] is `'seed'`.
  /// - [format]: optional `'seed'` or `'scalar'` to disambiguate a 32-byte
  ///   ed25519 key. Ignored for `secp256k1`.
  /// - [encoding]: optional, settles an input with several readings (e.g. a
  ///   string that is both base58 and base64): the
  ///   [PrivateKeyInspection.encoding] of the reading to import.
  /// - [password]: the password of an Ethereum keystore.
  /// - [curve]: `'secp256k1'` (EVM / Bitcoin family) or `'ed25519'` (Solana).
  /// - [name]: human-readable wallet name (untrusted display string).
  /// - [keys]: a single [KeyDescription] specifying how to encrypt the
  ///   imported share at rest. Typically a Password descriptor; supports
  ///   the same `Password` / `StoreKey` / `RemoteKey` / `Plain` types
  ///   the existing wallet creation flow accepts.
  ///
  /// An uncompressed WIF imports as the same key, and the wallet signs with
  /// its compressed public key: Bitcoin held at the uncompressed address is
  /// not reachable from it (see [PrivateKeyInspection.compressed]).
  Future<Wallet> importPrivateKey({
    required String privateKey,
    required String curve,
    required String name,
    required List<KeyDescription> keys,
    String? format,
    String? encoding,
    String? password,
  }) async {
    final data = await _conn.request('Wallet:importPrivateKey', 'POST', {
      'PrivateKey': privateKey,
      'Curve': curve,
      'Name': name,
      'Keys': keys.map((k) => k.toJson()).toList(),
      if (format != null) 'Format': format,
      if (encoding != null) 'Encoding': encoding,
      if (password != null) 'Password': password,
    });
    return Wallet.fromJson(data as Map<String, dynamic>);
  }

  /// Inspect a private key without storing anything: its format, the
  /// curve(s) it can be, whether it is ambiguous, a WIF's compression, and
  /// the addresses [importPrivateKey] with the same [curve] / [format] /
  /// [encoding] / [password] would produce. A keystore given without
  /// [password] comes back with [PrivateKeyInspection.needsPassword]; a wrong
  /// password throws. [returnKey] adds the canonical hex key (a keystore's
  /// decrypted key) — handle it as the secret it is.
  Future<PrivateKeyInspection> inspectPrivateKey({
    required String privateKey,
    String? curve,
    String? format,
    String? encoding,
    String? password,
    bool returnKey = false,
  }) async {
    final data = await _conn.request('Wallet:inspectPrivateKey', 'POST', {
      'PrivateKey': privateKey,
      if (curve != null) 'Curve': curve,
      if (format != null) 'Format': format,
      if (encoding != null) 'Encoding': encoding,
      if (password != null) 'Password': password,
      if (returnKey) 'ReturnKey': true,
    });
    return PrivateKeyInspection.fromJson(
        Map<String, dynamic>.from(data as Map));
  }

  /// Reveal the secret of a single-key imported wallet: its recovery phrase
  /// (plus BIP-39 passphrase) if it was imported from a mnemonic, else its
  /// private key — for Solana keys imported from a standard export, in the
  /// base58 keypair form Phantom / Solflare accept (see [WalletSecret.format]).
  ///
  /// [keys] is the wallet's single unlock [KeyDescription] (typically the
  /// Password used at import). Promoted / MPC wallets have no single secret
  /// and are refused. Gate this behind an explicit user confirmation.
  Future<WalletSecret> exportSecret(
    String walletId, {
    required List<KeyDescription> keys,
  }) async {
    final data = await _conn.request('Wallet/$walletId:exportSecret', 'POST', {
      'Keys': keys.map((k) => k.toJson()).toList(),
    });
    return WalletSecret.fromJson(Map<String, dynamic>.from(data as Map));
  }

  /// Generate a fresh English BIP39 recovery phrase — the native twin of
  /// the browser build's `generate_mnemonic`.
  ///
  /// [words] is 12 (default, 128-bit entropy), 15, 18, 21 or 24 (256-bit),
  /// the same lengths [importMnemonic] accepts. The entropy
  /// comes from the OS RNG inside libwallet; nothing is stored. Show the
  /// phrase to the user for backup, then pass it to [importMnemonic]. Any
  /// other [words] value throws.
  Future<String> generateMnemonic({int words = 12}) async {
    final data = await _conn.request('Wallet:generateMnemonic', 'POST', {
      'Words': words,
    });
    return (data as Map)['Mnemonic'] as String;
  }

  /// Whether [mnemonic] is a valid English BIP39 phrase, checksum included
  /// (the browser's `validate_mnemonic`). Returns false for a bad phrase
  /// instead of throwing — use it to validate input before [importMnemonic].
  Future<bool> validateMnemonic(String mnemonic) async {
    final data = await _conn.request('Wallet:validateMnemonic', 'POST', {
      'Mnemonic': mnemonic,
    });
    return (data as Map)['Valid'] == true;
  }

  /// Import a BIP39 mnemonic phrase as a 1-of-1 wallet.
  ///
  /// The mnemonic's wordlist language is auto-detected (English, Japanese,
  /// Korean, Spanish, Chinese Simplified / Traditional, French, Italian,
  /// or Czech). Stored as decoded entropy + the detected language tag, so
  /// the same backup can be re-rendered in any other BIP39 language later
  /// for display — the seed derivation is always done in the original
  /// language to keep the wallet's address stable (BIP39 PBKDF2 is
  /// sensitive to the literal mnemonic string).
  ///
  /// The wallet is signable immediately and promotable via [promote].
  ///
  /// - [mnemonic]: 12, 15, 18, 21, or 24 BIP39 words separated by spaces.
  /// - [passphrase]: optional BIP39 passphrase ('' = none).
  /// - [curve], [name], [keys]: same semantics as [importPrivateKey].
  Future<Wallet> importMnemonic({
    required String mnemonic,
    String passphrase = '',
    required String curve,
    required String name,
    required List<KeyDescription> keys,
  }) async {
    final data = await _conn.request('Wallet:importMnemonic', 'POST', {
      'Mnemonic': mnemonic,
      'Passphrase': passphrase,
      'Curve': curve,
      'Name': name,
      'Keys': keys.map((k) => k.toJson()).toList(),
    });
    return Wallet.fromJson(data as Map<String, dynamic>);
  }

  /// Probe on-chain activity for every BIP44 standard derivation path
  /// under a mnemonic-backed wallet. Returns one row per
  /// (chain, BIP variant) candidate with the derived address and a
  /// `hasActivity` flag; the host UI uses the result to decide which
  /// chains to migrate to MPC (see [promoteMnemonic]) or to surface to
  /// the user for manual selection when nothing has activity yet.
  ///
  /// - [walletId]: the mnemonic-backed wallet's ID.
  /// - [keys]: length 1 — decrypts the mnemonic share. Typically the
  ///   Password used at import time.
  /// - [networks]: optional filter; pass e.g. `['ethereum','solana']`
  ///   to limit probing to those chains. Empty/null probes all
  ///   supported chains (Bitcoin, Litecoin, Monacoin, Bitcoin Cash,
  ///   Dogecoin, Ethereum, Solana).
  /// - [timeoutSeconds]: per-probe timeout budget; default 10 s.
  ///   RPC failures land on `row.error` rather than failing the
  ///   whole request.
  Future<List<ProbeActivityRow>> probeActivity(
    String walletId, {
    required List<KeyDescription> keys,
    List<String>? networks,
    int timeoutSeconds = 10,
  }) async {
    final data = await _conn.request('Wallet/$walletId:probeActivity', 'POST', {
      'Keys': keys.map((k) => k.toJson()).toList(),
      if (networks != null) 'Networks': networks,
      'Timeout': timeoutSeconds,
    });
    if (data == null) return [];
    return (data as List)
        .map((e) => ProbeActivityRow.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
  }

  /// Migrate a mnemonic-backed wallet into N fresh MPC wallets, one
  /// per chain in [chains]. Each migration derives the mnemonic at the
  /// chain's BIP32 / SLIP-0010 path and reshares the resulting privkey
  /// into a new TSS committee; the source mnemonic wallet is NOT
  /// modified, so the caller keeps it until every migrated wallet is
  /// validated.
  ///
  /// Both curves are supported and can fan out from a single mnemonic
  /// in one call. Each [ChainMigration] picks its `curve`
  /// independently:
  ///
  /// - `secp256k1` → BIP32 derivation → **DKLs23** MPC wallet
  ///   (Bitcoin, Ethereum, EVM family).
  /// - `ed25519`   → SLIP-0010 derivation → **FROST** MPC wallet
  ///   (Solana, Sui, etc.).
  ///
  /// A single BIP39 seed feeds both derivations, so one call can
  /// produce e.g. an Ethereum MPC wallet AND a Solana MPC wallet
  /// together. Leave [ChainMigration.curve] empty for the
  /// backwards-compat default of secp256k1.
  ///
  /// ## Committee shape
  ///
  /// [newKeys] must contain **at least 2** [KeyDescription]s — modern
  /// FROST / DKLs23 wallets are inherently multi-party so a single-
  /// party committee is rejected (`PromoteMnemonic: New must contain
  /// at least 2 KeyDescriptions`). The canonical and recommended
  /// shape, identical to what the standard wallet-create flow uses,
  /// is the 1-of-3 committee:
  ///
  /// ```dart
  /// newKeys: [
  ///   KeyDescription.storeKey(storePair.publicKey),  // device-local
  ///   KeyDescription.remoteKey(remoteKeyId),          // 2FA server-side
  ///   KeyDescription.password(password),              // user-memorised
  /// ],
  /// threshold: 1,
  /// ```
  ///
  /// 1-of-2 (e.g. `[StoreKey + Password]`) is allowed but degrades
  /// recovery — losing the device with no remote key in the committee
  /// means the password is the only path back to the wallet. Prefer
  /// 1-of-3 unless you have a specific reason.
  ///
  /// - [walletId]: the source mnemonic wallet's ID.
  /// - [oldKeys]: length 1, decrypts the source mnemonic.
  /// - [chains]: 1+ entries, typically built from [probeActivity]
  ///   rows the user selected.
  /// - [newKeys]: the TSS committee shape applied to EACH new
  ///   wallet (same committee, independent shares).
  /// - [threshold]: TSS threshold for the new committee
  ///   (1 ≤ threshold < [newKeys].length).
  Future<List<Wallet>> promoteMnemonic(
    String walletId, {
    required List<KeyDescription> oldKeys,
    required List<ChainMigration> chains,
    required List<KeyDescription> newKeys,
    required int threshold,
  }) async {
    final data = await _conn.request('Wallet/$walletId:promoteMnemonic', 'POST', {
      'Old': oldKeys.map((k) => k.toJson()).toList(),
      'Chains': chains.map((c) => c.toJson()).toList(),
      'New': newKeys.map((k) => k.toJson()).toList(),
      'Threshold': threshold,
    });
    if (data == null) return [];
    return (data as List)
        .map((e) => Wallet.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
  }

  /// Promote an imported 1-of-1 wallet (RawKey / Mnemonic) to a normal
  /// N-of-T TSS wallet via tss-lib's resharing protocol. The master
  /// pubkey and chaincode are preserved (the wallet's address does NOT
  /// change), only the storage of the signing key changes — the
  /// imported share is replaced by [newKeys] split into TSS shares
  /// with a [threshold]-of-N reconstruction policy.
  ///
  /// Both curves are supported:
  ///
  /// - `secp256k1` source → **DKLs23** MPC (Bitcoin, Ethereum, EVM).
  /// - `ed25519`   source → **FROST**  MPC (Solana, Sui).
  ///
  /// ## Committee shape
  ///
  /// [newKeys] must contain **at least 2** [KeyDescription]s — modern
  /// FROST / DKLs23 wallets are inherently multi-party so a single-
  /// party committee is rejected (`Promote: New must contain at least
  /// 2 KeyDescriptions`). The canonical and recommended shape,
  /// identical to what the standard wallet-create flow uses, is the
  /// 1-of-3 committee:
  ///
  /// ```dart
  /// newKeys: [
  ///   KeyDescription.storeKey(storePair.publicKey),  // device-local
  ///   KeyDescription.remoteKey(remoteKeyId),          // 2FA server-side
  ///   KeyDescription.password(password),              // user-memorised
  /// ],
  /// threshold: 1,
  /// ```
  ///
  /// 1-of-2 is allowed (e.g. `[StoreKey + Password]`) but degrades
  /// recovery. Prefer 1-of-3 unless you have a specific reason.
  ///
  /// - [walletId]: the imported wallet's ID.
  /// - [oldKeys]: a single [KeyDescription] that decrypts the imported
  ///   share (e.g., the Password used at import time).
  /// - [newKeys]: ≥ 2 [KeyDescription]s for the new TSS committee.
  /// - [threshold]: minimum signers required (1 ≤ threshold < newKeys.length).
  Future<Wallet> promote(
    String walletId, {
    required List<KeyDescription> oldKeys,
    required List<KeyDescription> newKeys,
    required int threshold,
  }) async {
    final data = await _conn.request('Wallet/$walletId:promote', 'POST', {
      'Old': oldKeys.map((k) => k.toJson()).toList(),
      'New': newKeys.map((k) => k.toJson()).toList(),
      'Threshold': threshold,
    });
    return Wallet.fromJson(data as Map<String, dynamic>);
  }

  /// Reshare wallet keys. Yields progress updates, then the regenerated
  /// wallet with its new key shares.
  ///
  /// A Password entry of [newKeys] that carries the same password as a
  /// Password entry of [oldKeys] keeps it: that password has just unlocked
  /// the old share, so the password policy is not applied to it. This is how
  /// a wallet restored from a backup, whose password may predate the policy,
  /// gets a share for the new device. Any other password in [newKeys] is new
  /// and must pass the policy (check it first with `Password:check`).
  Stream<ProgressOr<Wallet>> reshare(
    String walletId, {
    required List<KeyDescription> oldKeys,
    required List<KeyDescription> newKeys,
  }) async* {
    final stream = _conn.send('Wallet/$walletId:reshare', 'POST', {
      'Old': oldKeys.map((k) => k.toJson()).toList(),
      'New': newKeys.map((k) => k.toJson()).toList(),
    });
    await for (final resp in stream) {
      if (resp.isError) throw LibwalletException.fromResponse(resp);
      if (resp.isProgress) {
        final d = resp.data as Map<String, dynamic>;
        yield Progress((d['progress'] as num?)?.toDouble() ?? 0.0);
      } else {
        yield Complete(Wallet.fromJson(resp.data as Map<String, dynamic>));
      }
    }
  }

  /// Repair the wallet's server-side RemoteKey (2FA) share from the local
  /// backup copy.
  ///
  /// The RemoteKey share is stored server-side per `crws-…` record and
  /// overwritten in place by share uploads. A reshare abandoned mid-upload
  /// (e.g. a network timeout during the final `setGeneratedKey` step) can
  /// leave the server holding a share from the abandoned ceremony while the
  /// wallet keeps its old committee — after which any ceremony needing the
  /// RemoteKey's participation (e.g. device-share recovery) stalls with
  /// "participant stopped responding".
  ///
  /// Because the wallet keeps a byte-identical, fleet-encrypted copy of the
  /// uploaded share in its key data (and `Wallet:backup` preserves it), a
  /// wallet restored from backup can push that consistent copy back:
  ///
  /// ```dart
  /// // 1. fresh 2FA session
  /// final s = await client.remoteKeys.reshare(key: oldRemoteKey.key);
  /// final v = await client.remoteKeys.validate(session: s.session, code: code);
  /// // 2. repair the server-side share
  /// await client.wallets.repairRemoteKey(walletId, remoteKey: v.remoteKey);
  /// // 3. then run the recovery reshare with ANOTHER fresh session as usual
  /// ```
  ///
  /// The share blob is encrypted to the signing fleet's keys; neither this
  /// device nor the transport ever sees the share plaintext.
  Future<Wallet> repairRemoteKey(String walletId,
      {required String remoteKey}) async {
    final data = await _conn.request(
        'Wallet/$walletId:repairRemoteKey', 'POST', {'Key': remoteKey});
    return Wallet.fromJson(data as Map<String, dynamic>);
  }

  /// Run the mobile-led ClawdWallet keygen ceremony (Stage 1).
  ///
  /// Mobile is the keygen leader: this call sends a
  /// `walletsign/<sid>/init` message to each non-self peer (agent +
  /// wdrone) over Spot, then drives the local eddsatss keygen party to
  /// completion. The session row identified by [remoteKey] must already
  /// be Status=valid on the phplatform policy module side
  /// (Crypto/ClawdWallet:create handles that).
  ///
  /// - [remoteKey]: `<crws-id>:<crwsv-id>` issued by the policy module.
  /// - [peers]: full committee from the `:create` response, each entry
  ///   shaped `{spot_id, moniker, key}` where `key` is base64url of the
  ///   peer's raw Ed25519 pubkey bytes. Pass through verbatim.
  /// - [wdroneSpotId]: explicit wdrone spot id (also present in [peers]).
  /// - [name]: human-readable wallet name.
  /// - [curve]: `'ed25519'` only in Stage 1.
  /// - [meMoniker]: optional override for selecting this party in the
  ///   committee; defaults to matching the local Spot TargetId against
  ///   [peers].
  ///
  /// Returns `{wlt_id, solana_address, pubkey}` on success.
  Future<Map<String, dynamic>> initiateKeygen({
    required String remoteKey,
    required List<Map<String, dynamic>> peers,
    required String wdroneSpotId,
    required String name,
    String curve = 'ed25519',
    String? meMoniker,
  }) async {
    final data = await _conn.request('Wallet:initiateKeygen', 'POST', {
      'remote_key': remoteKey,
      'peers': peers,
      'wdrone_spot_id': wdroneSpotId,
      'name': name,
      'curve': curve,
      if (meMoniker != null) 'me_moniker': meMoniker,
    });
    return Map<String, dynamic>.from(data as Map);
  }

  /// Provision an agent-controlled wallet end-to-end: opens the
  /// server-side WalletSign session + skill policy, then drives the
  /// 3-party EdDSA keygen ceremony with the agent and wdrone, and
  /// returns the new wallet id + Solana address.
  ///
  /// Internally this:
  ///   1. Asks libwallet to build the `Crypto/WalletSign:newAgent` body
  ///      (libwallet fills in `mobile_spot_id` from its own Spot
  ///      TargetId — the host never has to read that value);
  ///   2. POSTs the body to phplatform using [api] (the host's existing
  ///      `AtOnline` session — libwallet stays out of bearer-token
  ///      management);
  ///   3. Hands the response back to libwallet's `Wallet:initiateKeygen`
  ///      which drives the keygen committee to completion.
  ///
  /// Inputs:
  /// - [api]: the host app's logged-in `AtOnline` session. Libwallet
  ///   does not store or reuse it — it's passed through to one
  ///   authenticated POST.
  /// - [name]: wallet name (also used as `Number` on the server row).
  /// - [agentSpotId]: agent's Spot identity (`k.<base64url>`), typically
  ///   from a successful pairing handshake (`clawdWallet.pair`).
  /// - [policy]: skill-policy fields. Stage 1 accepts
  ///   `per_tx_max_usd` (num), `daily_max_usd` (num),
  ///   `recipient_allowlist` (`List<String>`), `recipient_denylist`
  ///   (`List<String>`). Pass-through — libwallet doesn't interpret the
  ///   shape; the policy module on phplatform validates.
  ///
  /// Throws on any failure (network, server, keygen). The wallet is not
  /// rolled back on partial failure — the host should surface the error
  /// and let the user retry (a fresh keygen session is opened each call).
  Future<CreateAgentWalletResult> createAgentWallet({
    required AtOnline api,
    required String name,
    required String agentSpotId,
    required Map<String, dynamic> policy,
  }) async {
    // 1. Compose the newAgent body server-side so mobile_spot_id is
    //    filled in from libwallet's Spot client — the host never has
    //    to know about spot ids.
    final body = await _conn.request('Wallet:buildNewAgentBody', 'POST', {
      'name': name,
      'agent_spot_id': agentSpotId,
      'policy': policy,
    });
    final bodyMap = Map<String, dynamic>.from(body as Map);

    // 2. User-authenticated POST through the host's atonline session.
    final apiResp = await api.authReq(
      'Crypto/WalletSign:newAgent',
      method: 'POST',
      body: bodyMap,
    );
    final data = Map<String, dynamic>.from(apiResp.data as Map);

    // 3. Drive the keygen ceremony. The init_payload.peers list is the
    //    canonical committee assembled server-side.
    final remoteKey = data['remote_key'] as String?;
    final wdroneSpotId = data['wdrone_spot_id'] as String?;
    final initPayload = data['init_payload'];
    final rawPeers =
        (initPayload is Map ? initPayload['peers'] : null) as List?;
    if (remoteKey == null ||
        wdroneSpotId == null ||
        rawPeers == null ||
        rawPeers.isEmpty) {
      throw StateError(
        'Crypto/WalletSign:newAgent response is missing keygen material '
        '(remote_key, wdrone_spot_id, init_payload.peers)',
      );
    }
    final peers = rawPeers
        .map<Map<String, dynamic>>((p) => Map<String, dynamic>.from(p as Map))
        .toList();

    final kg = await initiateKeygen(
      remoteKey: remoteKey,
      peers: peers,
      wdroneSpotId: wdroneSpotId,
      name: name,
    );
    return CreateAgentWalletResult(
      walletId: (kg['wlt_id'] as String?) ?? '',
      solanaAddress: (kg['solana_address'] as String?) ?? '',
      pubkey: (kg['pubkey'] as String?) ?? '',
    );
  }

  /// Join a ClawdWallet sign ceremony (Stage 1).
  ///
  /// Mobile is *not* a signer in the 2-of-3 ClawdWallet sign topology
  /// (agent + wdrone do the signing), so this is wired for completeness
  /// and for any future flow that wants mobile to co-sign. Joiner-only:
  /// expects an inbound `walletsign/<sid>/init` message from the
  /// initiator (the agent for tx-sign).
  ///
  /// - [walletId]: the local wallet's `wlt-*` id (returned by
  ///   [initiateKeygen]).
  /// - [remoteKey]: `<crws-id>:<crwsv-id>` for the sign session.
  /// - [peers]: signer committee from the policy module, same shape as
  ///   [initiateKeygen] peers.
  /// - [digest]: base64 of the 32-byte digest to sign.
  /// - [curve]: `'ed25519'` only in Stage 1.
  /// - [meMoniker]: optional override for selecting this party.
  ///
  /// Returns `{signature}` where `signature` is base64 of the 64-byte
  /// Ed25519 signature.
  Future<Map<String, dynamic>> joinSign({
    required String walletId,
    required String remoteKey,
    required List<Map<String, dynamic>> peers,
    required String digest,
    String curve = 'ed25519',
    String? meMoniker,
  }) async {
    final data = await _conn.request('Wallet:joinSign', 'POST', {
      'wlt_id': walletId,
      'remote_key': remoteKey,
      'peers': peers,
      'digest': digest,
      'curve': curve,
      if (meMoniker != null) 'me_moniker': meMoniker,
    });
    return Map<String, dynamic>.from(data as Map);
  }
}

/// Result of [WalletApi.createAgentWallet].
class CreateAgentWalletResult {
  /// New wallet's local id (`wlt-*`).
  final String walletId;

  /// Wallet's Solana address (base58 of the 32-byte ed25519 pubkey).
  /// Show this on the funding screen so the owner can send SOL + USDC.
  final String solanaAddress;

  /// Base64url of the raw ed25519 pubkey. Useful for diagnostics; the
  /// human-visible value is [solanaAddress].
  final String pubkey;

  const CreateAgentWalletResult({
    required this.walletId,
    required this.solanaAddress,
    required this.pubkey,
  });

  @override
  String toString() =>
      'CreateAgentWalletResult($walletId, $solanaAddress)';
}

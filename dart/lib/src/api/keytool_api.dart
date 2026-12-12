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

  /// Check a signature (no session needed). [scheme]: `evm`, `eip712`,
  /// `bitcoin`, `bip322` or `solana`. [messageEncoding]: `utf8` (default), `hex` or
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

  // ── Transactions without a session ──────────────────────────────────────
  //
  // These pass the engines' JSON through (see `docs/keytool.md`,
  // "Transactions"). Each is offline unless documented online; an online
  // call shows the node your addresses and IP. [rpc] defaults to the
  // documented endpoint of the chain.

  Future<Map<String, dynamic>> _tx(String action, Map<String, dynamic> params) async =>
      Map<String, dynamic>.from(await _conn.request('KeyTool:$action', 'POST', params) as Map);

  /// EVM: the unsigned transaction and the hash an external signer signs,
  /// for [tx] (the engine's spec; `key` may be left out). [fill]: online.
  Future<Map<String, dynamic>> evmPrepare(Map<String, dynamic> tx, {bool fill = false, String? rpc}) =>
      _tx('evmPrepare', {'Tx': tx, if (fill) 'Fill': true, if (rpc != null) 'Rpc': rpc});

  /// EVM: put an external signer's hex [signature] (`r‖s‖v` or `r‖s`) on [tx].
  /// A blob transaction takes its [blobSidecar] (`{blobs, commitments,
  /// proofs}`) for its network form (`Signed.networkRaw`).
  Future<Map<String, dynamic>> evmAttachSignature(Map<String, dynamic> tx, String signature,
          {String? from, Map<String, dynamic>? blobSidecar}) =>
      _tx('evmAttachSignature', {
        'Tx': tx,
        'Signature': signature,
        if (from != null) 'From': from,
        if (blobSidecar != null) 'BlobSidecar': blobSidecar,
      });

  /// EVM: explain a [raw] transaction or a [tx] spec.
  Future<Map<String, dynamic>> evmPreview({String? raw, Map<String, dynamic>? tx, String? balance, List<String>? signatures}) =>
      _tx('evmPreview', {
        if (raw != null) 'Raw': raw,
        if (tx != null) 'Tx': tx,
        if (balance != null) 'Balance': balance,
        if (signatures != null) 'Signatures': signatures,
      });

  /// EVM, online: send a signed [raw] transaction. Returns `{Hash, ChainId, Rpc}`.
  Future<Map<String, dynamic>> evmBroadcast(String raw, {int? chainId, String? rpc}) =>
      _tx('evmBroadcast', {'Raw': raw, if (chainId != null) 'ChainId': chainId, if (rpc != null) 'Rpc': rpc});

  /// EVM, online: the native balance of [address].
  Future<Map<String, dynamic>> evmBalance(String address, int chainId, {String? rpc}) =>
      _tx('evmBalance', {'Address': address, 'ChainId': chainId, if (rpc != null) 'Rpc': rpc});

  /// Solana: splice signatures made elsewhere (`{'Pubkey', 'Signature'}`)
  /// into [transaction] (base64 or base58). [addressLookupTables]
  /// (`[{account, addresses}]`) resolve a v0 message's looked-up accounts
  /// in the preview.
  Future<Map<String, dynamic>> solAddSignatures(String transaction, List<Map<String, String>> signatures,
          {List<Map<String, dynamic>>? addressLookupTables}) =>
      _tx('solAddSignatures', {
        'Transaction': transaction,
        'Signatures': signatures,
        if (addressLookupTables != null) 'AddressLookupTables': addressLookupTables,
      });

  /// Solana: decode a transaction or message for review.
  /// [addressLookupTables] (`[{account, addresses}]`, e.g. [solLookupTable]'s
  /// `Table`) resolve a v0 message's looked-up accounts.
  Future<Map<String, dynamic>> solInspect(String transaction, {List<Map<String, dynamic>>? addressLookupTables}) =>
      _tx('solInspect', {
        'Transaction': transaction,
        if (addressLookupTables != null) 'AddressLookupTables': addressLookupTables,
      });

  /// Solana, online: fetch the address lookup table at [account]. Returns
  /// `{Table: {account, addresses, authority, active, deactivationSlot,
  /// lastExtendedSlot, lastExtendedSlotStartIndex}, Rpc}`.
  Future<Map<String, dynamic>> solLookupTable(String account, {String? rpc}) =>
      _tx('solLookupTable', {'Account': account, if (rpc != null) 'Rpc': rpc});

  /// Solana, online: fill in the blockhash / nonce value, rents, token
  /// decimals and missing lookup table addresses of [tx]. Returns
  /// `{Tx, Notes, Rpc}`.
  Future<Map<String, dynamic>> solPrepare(Map<String, dynamic> tx, {String? rpc}) =>
      _tx('solPrepare', {'Tx': tx, if (rpc != null) 'Rpc': rpc});

  /// Solana, online: simulate [transaction]. Returns `{Simulation, Fee, Rpc}`.
  Future<Map<String, dynamic>> solSimulate(String transaction, {bool sigVerify = false, String? rpc}) =>
      _tx('solSimulate', {'Transaction': transaction, if (sigVerify) 'SigVerify': true, if (rpc != null) 'Rpc': rpc});

  /// Solana, online: send a fully signed [transaction]. Returns `{Signature, Rpc}`.
  Future<Map<String, dynamic>> solSend(String transaction, {String? rpc}) =>
      _tx('solSend', {'Transaction': transaction, if (rpc != null) 'Rpc': rpc});

  /// Bitcoin: a plan as an unsigned PSBT (`{Psbt, PsbtHex}`). [online]
  /// adds every input's previous transaction.
  Future<Map<String, dynamic>> btcPsbt(Map<String, dynamic> plan, {bool online = false, String? rpc}) =>
      _tx('btcPsbt', {'Plan': plan, if (online) 'Online': true, if (rpc != null) 'Rpc': rpc});

  /// Bitcoin: the union of PSBTs of one transaction.
  Future<Map<String, dynamic>> btcPsbtCombine(List<String> psbts) => _tx('btcPsbtCombine', {'Psbts': psbts});

  /// Bitcoin: finalize what has its signatures; [extract] also returns the
  /// network transaction as `Signed`.
  Future<Map<String, dynamic>> btcPsbtFinalize(String psbt, {bool extract = false}) =>
      _tx('btcPsbtFinalize', {'Psbt': psbt, if (extract) 'Extract': true});

  /// Bitcoin: the network transaction of a finalized PSBT (`{Signed}`).
  Future<Map<String, dynamic>> btcPsbtExtract(String psbt) => _tx('btcPsbtExtract', {'Psbt': psbt});

  /// Bitcoin: what a [raw] transaction or [psbt] does (no held keys known).
  Future<Map<String, dynamic>> btcPreview(String chainId, {String? raw, String? psbt, Map<String, String>? prevTxs}) =>
      _tx('btcPreview', {
        'ChainId': chainId,
        if (raw != null) 'Raw': raw,
        if (psbt != null) 'Psbt': psbt,
        if (prevTxs != null) 'PrevTxs': prevTxs,
      });

  /// Bitcoin, online: the node's fee estimate. [priority]: `low`,
  /// `medium` (default) or `high`. Returns `{FeeRate, Target, Rpc}`.
  Future<Map<String, dynamic>> btcFeeRate(String chainId, {String? priority, String? rpc}) =>
      _tx('btcFeeRate', {'ChainId': chainId, if (priority != null) 'Priority': priority, if (rpc != null) 'Rpc': rpc});

  /// Bitcoin, offline: the txid and wtxid of a [raw] transaction, signed
  /// or not (what `PrevTxs` is keyed by). Returns `{Txid, Wtxid, Size,
  /// VSize, Weight, Segwit, Inputs, Outputs, UnsignedInputs}`.
  Future<Map<String, dynamic>> btcTxid(String raw, {String? chainId}) =>
      _tx('btcTxid', {'Raw': raw, if (chainId != null) 'ChainId': chainId});

  /// Bitcoin, online: the node's best block height (for anti-fee-sniping
  /// and confirmations). Returns `{ChainId, Height, Rpc}`.
  Future<Map<String, dynamic>> btcTipHeight(String chainId, {String? rpc}) =>
      _tx('btcTipHeight', {'ChainId': chainId, if (rpc != null) 'Rpc': rpc});

  /// EVM, online: the latest block number, after checking the node serves
  /// [chainId]. Returns `{ChainId, BlockNumber, Rpc}`.
  Future<Map<String, dynamic>> evmBlockNumber(int chainId, {String? rpc}) =>
      _tx('evmBlockNumber', {'ChainId': chainId, if (rpc != null) 'Rpc': rpc});

  /// EVM, offline: the RPC endpoint each of [chainIds] uses when no `rpc`
  /// is given (the chain registry's). Returns `{Rpcs: [{ChainId, Rpc,
  /// Name, Symbol}]}`; `Rpc` is null when none is known.
  Future<Map<String, dynamic>> evmDefaultRpc(List<int> chainIds) => _tx('evmDefaultRpc', {'ChainIds': chainIds});

  /// Solana, online: the current slot. [commitment]: `processed`,
  /// `confirmed` or `finalized` (default: the node's). Returns `{Slot,
  /// Commitment?, Rpc}`.
  Future<Map<String, dynamic>> solSlot({String? commitment, String? rpc}) =>
      _tx('solSlot', {if (commitment != null) 'Commitment': commitment, if (rpc != null) 'Rpc': rpc});

  /// Bitcoin, online: send a signed [raw] transaction. Returns `{Txid, Rpc}`.
  Future<Map<String, dynamic>> btcBroadcast(String chainId, String raw, {String? rpc}) =>
      _tx('btcBroadcast', {'ChainId': chainId, 'Raw': raw, if (rpc != null) 'Rpc': rpc});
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

  /// Watch-only entries: held with no secret, so they can't sign or be
  /// exported — someone else's coins, to track and to plan for (their owner
  /// signs, through a PSBT). Give one of:
  /// - [key]: an address, a public key or an extended public key, told
  ///   apart by its form;
  /// - [address]: a Bitcoin-family (on [chain], else the first network that
  ///   reads it), EVM, Tron or Solana address;
  /// - [publicKey]: hex, 33-byte compressed or 65-byte uncompressed
  ///   secp256k1, or 32 bytes with [curve] `secp256k1` (x-only, taproot) or
  ///   `ed25519`.
  /// An xpub / ypub / zpub / tpub / upub / vpub gives one entry per public
  /// child: [paths] (non-hardened, below it) or a range of [rangeCount]
  /// addresses from [rangeStart] on branch [rangeBranch] (`0` receive, `1`
  /// change). Its key [origin] (`73c5da0a/84'/0'/0'`, or written in front of
  /// the key as `[73c5da0a/84'/0'/0']xpub…`) goes into exported PSBTs so the
  /// owner's wallet recognises its inputs.
  Future<KeyToolImport> importWatch({
    String? key,
    String? address,
    String? publicKey,
    String? curve,
    String? chain,
    String? origin,
    List<String>? paths,
    int? rangeCount,
    int? rangeStart,
    String? rangeBranch,
    String? label,
  }) async =>
      KeyToolImport.fromJson(await _call('import', {
        'Type': 'watch',
        if (key != null) 'Key': key,
        if (address != null) 'Address': address,
        if (publicKey != null) 'PublicKey': publicKey,
        if (curve != null) 'Curve': curve,
        if (chain != null) 'Chain': chain,
        if (origin != null) 'Origin': origin,
        if (paths != null) 'Paths': paths,
        if (rangeCount != null)
          'Range': {
            'Count': rangeCount,
            if (rangeStart != null) 'Start': rangeStart,
            if (rangeBranch != null) 'Branch': rangeBranch,
          },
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
  /// picks the chain and address type). [scheme]: `evm` (EIP-191),
  /// `eip712` ([message] is the typed-data JSON), `bitcoin`, `bip322` or
  /// `solana`.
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

  // ── Transactions with held keys ────────────────────────────────────────
  //
  // These pass the engines' JSON through (see `docs/keytool.md`,
  // "Transactions"). Keys are named by id or by one of their addresses.
  // Offline unless an online flag is set; an online call shows the node
  // your addresses and IP. [rpc] defaults to the chain's documented
  // endpoint.

  /// Bitcoin: plan a transaction (`Tx` is the engine's plan request; coins
  /// may belong to several held keys). [tx] must name its `Change` (a held
  /// key `{'key', 'script'}`, an address or `'none'`). [order]: `random`
  /// (default), `bip69` or `as-given`. [height] sets the locktime against
  /// fee sniping; [online] lists the coins of [from], estimates the fee rate
  /// and reads the height. Returns `{Plan, Preview, Height?, Rpc?}`.
  Future<Map<String, dynamic>> btcPlan(
    Map<String, dynamic> tx, {
    String? order,
    bool? antiFeeSniping,
    int? height,
    bool online = false,
    List<String>? from,
    String? priority,
    int? spacingMs,
    String? rpc,
  }) =>
      _call('btcPlan', {
        'Tx': tx,
        if (order != null) 'Order': order,
        if (antiFeeSniping != null) 'AntiFeeSniping': antiFeeSniping,
        if (height != null) 'Height': height,
        if (online) 'Online': true,
        if (from != null) 'From': from,
        if (priority != null) 'Priority': priority,
        if (spacingMs != null) 'SpacingMs': spacingMs,
        if (rpc != null) 'Rpc': rpc,
      });

  /// Bitcoin: sign a [plan] with the held keys its inputs name. [online]
  /// fetches legacy inputs' previous transactions; [broadcast] sends it.
  /// Returns `{Signed: {Raw, Txid, …}, Preview, Plan, Txid?, Rpc?}` — or,
  /// when some inputs are a watch-only key's, `{Partial: true, Psbt,
  /// PsbtHex, SignedInputs, UnsignedInputs, Preview, Plan}`: a PSBT with the
  /// held keys' inputs signed, for the co-signer ([broadcast] is refused).
  Future<Map<String, dynamic>> btcSign(Map<String, dynamic> plan, {bool online = false, bool broadcast = false, String? rpc}) =>
      _call('btcSign', {'Plan': plan, if (online) 'Online': true, if (broadcast) 'Broadcast': true, if (rpc != null) 'Rpc': rpc});

  /// Bitcoin: sign what held keys can of any [psbt] (base64 or hex);
  /// [keys] defaults to every held secp256k1 key (watch-only keys are
  /// skipped, and refused when named).
  Future<Map<String, dynamic>> btcPsbtSign(String psbt, {List<String>? keys, List<String>? allowSighash, String? chainId}) =>
      _call('btcPsbtSign', {
        'Psbt': psbt,
        if (keys != null) 'Keys': keys,
        if (allowSighash != null) 'AllowSighash': allowSighash,
        if (chainId != null) 'ChainId': chainId,
      });

  /// Bitcoin: preview a [plan], [raw] transaction or [psbt], naming the held
  /// keys involved.
  Future<Map<String, dynamic>> btcPreview(String chainId, {Map<String, dynamic>? plan, String? raw, String? psbt, Map<String, String>? prevTxs}) =>
      _call('btcPreview', {
        'ChainId': chainId,
        if (plan != null) 'Plan': plan,
        if (raw != null) 'Raw': raw,
        if (psbt != null) 'Psbt': psbt,
        if (prevTxs != null) 'PrevTxs': prevTxs,
      });

  /// Bitcoin, online: the coins of [from] (key ids or addresses). One node
  /// sees them all; [spacingMs] asks each address on its own, spaced out.
  Future<Map<String, dynamic>> btcUtxos(String chainId, List<String> from, {int? spacingMs, String? rpc}) =>
      _call('btcUtxos', {'ChainId': chainId, 'From': from, if (spacingMs != null) 'SpacingMs': spacingMs, if (rpc != null) 'Rpc': rpc});

  /// EVM: build and sign [tx] (the engine's spec; `key` is a key id or
  /// address). [fill] completes it from the node first; [broadcast] sends
  /// it. Returns `{Signed: {raw, hash, from, …}, Preview, Tx, …}`.
  ///
  /// With a watch-only `key` (an EVM address, a public key) nothing is
  /// signed: `{WatchOnly: true, From, Unsigned: {unsigned, signingHash, …},
  /// Preview, Tx, …}`; its owner signs `signingHash`, and
  /// [evmAttachSignature] finishes it ([broadcast] is refused).
  Future<Map<String, dynamic>> evmSign(
    Map<String, dynamic> tx, {
    bool fill = false,
    bool broadcast = false,
    String? rpc,
    String? balance,
    List<String>? signatures,
    bool confirmDelegation = false,
    bool confirmAnyChain = false,
    Map<String, dynamic>? blobSidecar,
  }) =>
      _call('evmSign', {
        'Tx': tx,
        if (fill) 'Fill': true,
        if (broadcast) 'Broadcast': true,
        if (rpc != null) 'Rpc': rpc,
        if (balance != null) 'Balance': balance,
        if (signatures != null) 'Signatures': signatures,
        if (confirmDelegation) 'ConfirmDelegation': true,
        if (confirmAnyChain) 'ConfirmAnyChain': true,
        if (blobSidecar != null) 'BlobSidecar': blobSidecar,
      });

  /// EVM: sign one EIP-7702 authorization with held [key] (id or address),
  /// for a transaction another account sends: it delegates the key's
  /// account to the contract [address] (the zero address revokes) on
  /// [chainId] (0: EVERY chain) at the account's [nonce]. **A delegation
  /// hands the account to that code**: refused unless [confirmDelegation],
  /// and for chain id 0 [confirmAnyChain]. Returns `{Authorization (an
  /// `authorizationList` entry), Authority, SigningHash, Revocation,
  /// Warnings}`.
  Future<Map<String, dynamic>> evmSignAuthorization(
    String key, {
    required int chainId,
    required String address,
    required int nonce,
    bool confirmDelegation = false,
    bool confirmAnyChain = false,
  }) =>
      _call('evmSignAuthorization', {
        'Key': key,
        'Authorization': {'chainId': chainId, 'address': address, 'nonce': nonce},
        if (confirmDelegation) 'ConfirmDelegation': true,
        if (confirmAnyChain) 'ConfirmAnyChain': true,
      });

  /// EVM: put an external signature on [tx] (as [evmSign] of a watch-only
  /// key returned it): hex [signature] (`r‖s‖v` or `r‖s`), or [r], [s] and
  /// [yParity] (0/1) or [v] (27/28, EIP-155). It must recover to the
  /// address of `tx['key']` (or [from]). Returns `{Signed, Preview}`.
  Future<Map<String, dynamic>> evmAttachSignature(
    Map<String, dynamic> tx, {
    String? signature,
    String? r,
    String? s,
    int? yParity,
    int? v,
    String? from,
    Map<String, dynamic>? blobSidecar,
  }) =>
      _call('evmAttachSignature', {
        'Tx': tx,
        if (signature != null) 'Signature': signature,
        if (r != null) 'R': r,
        if (s != null) 'S': s,
        if (yParity != null) 'YParity': yParity,
        if (v != null) 'V': v,
        if (from != null) 'From': from,
        if (blobSidecar != null) 'BlobSidecar': blobSidecar,
      });

  /// EVM: the unsigned transaction and signing hash, the sender taken from
  /// a held key. [fill]: online.
  Future<Map<String, dynamic>> evmPrepare(Map<String, dynamic> tx, {bool fill = false, String? rpc}) =>
      _call('evmPrepare', {'Tx': tx, if (fill) 'Fill': true, if (rpc != null) 'Rpc': rpc});

  /// EVM, online: complete [tx] from the node (nonce, fees, gas, ERC-20
  /// decimals) without signing. Returns `{Tx, From, Balance, Filled, Rpc, Preview}`.
  Future<Map<String, dynamic>> evmFill(Map<String, dynamic> tx, {String? rpc}) =>
      _call('evmFill', {'Tx': tx, if (rpc != null) 'Rpc': rpc});

  /// EVM, online: the native balance of held [key] (id or address).
  Future<Map<String, dynamic>> evmBalance(String key, int chainId, {String? rpc}) =>
      _call('evmBalance', {'Key': key, 'ChainId': chainId, if (rpc != null) 'Rpc': rpc});

  /// Solana: compile [tx] and sign it with [signers] (ids or addresses;
  /// null: every held key the message needs; empty: none). [tx] may be a
  /// v0 message (`version: 'v0'`, `addressLookupTables`). [prepare],
  /// [simulate] and [send] are online. Returns `{Transaction, Tx, …}`.
  /// A watch-only signer signs nothing: its slot stays empty and is listed
  /// in `Transaction.watchOnly` (`[{pubkey, key}]`); its owner signs
  /// `Transaction.message`, added with [KeyToolApi.solAddSignatures].
  Future<Map<String, dynamic>> solBuild(
    Map<String, dynamic> tx, {
    List<String>? signers,
    bool prepare = false,
    bool simulate = false,
    bool send = false,
    String? rpc,
  }) =>
      _call('solBuild', {
        'Tx': tx,
        if (signers != null) 'Signers': signers,
        if (prepare) 'Prepare': true,
        if (simulate) 'Simulate': true,
        if (send) 'Send': true,
        if (rpc != null) 'Rpc': rpc,
      });

  /// Solana: sign an existing [transaction] or message (base64 / base58)
  /// with held keys. [addressLookupTables] (`[{account, addresses}]`)
  /// resolve a v0 message's looked-up accounts in the preview. Returns
  /// `{Transaction}`.
  Future<Map<String, dynamic>> solSign(String transaction,
          {List<String>? signers, List<Map<String, dynamic>>? addressLookupTables}) =>
      _call('solSign', {
        'Transaction': transaction,
        if (signers != null) 'Signers': signers,
        if (addressLookupTables != null) 'AddressLookupTables': addressLookupTables,
      });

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

  /// `scalar`, `seed` for an ed25519 seed, or `watch` for a watch-only key.
  final String keyType;

  /// Hex: compressed secp256k1 (x-only when [xOnly]), or ed25519. Empty for
  /// a watch-only address, whose public key isn't known.
  final String publicKey;

  /// Watch-only: held without a secret; it can't sign or be exported.
  final bool watch;

  /// A watch-only BIP-340 x-only key (its taproot addresses only).
  final bool xOnly;

  /// The key's BIP-32 origin when derived (a mnemonic's master fingerprint,
  /// or an extended key's origin): 8 hex digits, and the path from that key.
  final String? bip32Fingerprint;
  final String? bip32Path;

  /// `false` for an uncompressed WIF, `true` when known compressed, null
  /// when the format didn't say.
  final bool? compressed;

  /// `privateKey`, `mnemonic`, `xprv`, `generated` or `watch`.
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
    this.watch = false,
    this.xOnly = false,
    this.bip32Fingerprint,
    this.bip32Path,
  });

  factory KeyToolKey.fromJson(Map<String, dynamic> json) {
    final source = Map<String, dynamic>.from(json['Source'] as Map);
    final bip32 = source['Bip32'] is Map ? Map<String, dynamic>.from(source['Bip32'] as Map) : null;
    return KeyToolKey(
      id: json['Id'] as String,
      label: json['Label'] as String,
      curve: json['Curve'] as String,
      keyType: json['KeyType'] as String,
      publicKey: (json['PublicKey'] as String?) ?? '',
      compressed: json['Compressed'] as bool?,
      sourceType: source['Type'] as String,
      sourceFormat: source['Format'] as String,
      path: source['Path'] as String?,
      hint: source['Hint'] as String?,
      addresses: Map<String, String>.from(json['Addresses'] as Map),
      watch: json['Watch'] == true,
      xOnly: json['XOnly'] == true,
      bip32Fingerprint: bip32?['Fingerprint'] as String?,
      bip32Path: bip32?['Path'] as String?,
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

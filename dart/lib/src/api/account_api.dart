import 'dart:convert';
import 'dart:typed_data';

import '../client/transport.dart';
import '../models/account.dart';
import '../models/account_private_key.dart';
import '../models/asset.dart';
import '../models/key_description.dart';
import '../models/signed_message.dart';

/// Account CRUD and management.
class AccountApi {
  final Transport _conn;

  AccountApi(this._conn);

  /// List all accounts. Optionally filter by [wallet] ID, and by [chain]:
  /// a Bitcoin-family chain id (`litecoin`) or network key
  /// (`bitcoin.litecoin`) lists only the Bitcoin accounts whose coins can be
  /// on that chain — a signer's account of that chain ([Account.chain]), or
  /// one serving every chain — never a signer's account of another chain.
  /// Use it to pick the account to show or send Litecoin / Dogecoin with.
  Future<List<Account>> list({String? wallet, String? chain}) async {
    final params = <String, dynamic>{};
    if (wallet != null) params['Wallet'] = wallet;
    if (chain != null) params['Chain'] = chain;
    final data = await _conn.request('Account', 'GET', params.isNotEmpty ? params : null);
    if (data == null) return [];
    return (data as List)
        .map((e) => Account.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  /// Get an account by ID. Use `"@"` for the current account.
  Future<Account> get(String id) async {
    final data = await _conn.request('Account/$id', 'GET');
    return Account.fromJson(data as Map<String, dynamic>);
  }

  /// Get the current account.
  Future<Account> getCurrent() => get('@');

  /// Create a new account.
  ///
  /// Leave [index] null to let the backend assign the next free index for
  /// this wallet/type. Don't compute it from the account count: after a delete
  /// that would name a live index. An explicit [index] is deterministic, so
  /// re-creating one that exists returns the existing account unchanged.
  ///
  /// For a wallet imported from a mnemonic (`Wallet:importMnemonic`), pass
  /// [keys] — the same `KeyDescription` list that unlocks it for signing. Its
  /// accounts derive from the seed at the standard paths (MetaMask
  /// `m/44'/60'/0'/0/i`, BIP-84 `m/84'/0'/i'`, Phantom `m/44'/501'/i'/0'`), i.e.
  /// where the user's funds actually are; without [keys] the call fails. TSS
  /// wallets ignore [keys]: index 0 is the wallet's direct group key and higher
  /// indexes are public child derivations.
  ///
  /// `type: 'monero'` needs an imported seed that hasn't been promoted to MPC
  /// (and [keys]). [derivation] picks whose Monero keys the seed gives:
  /// `'ledger'` (the default, `m/44'/128'/i'/0/0`) or `'trezor'`
  /// (`m/44'/128'/i'`), so the same phrase opens the same Monero wallet as on
  /// that device.
  ///
  /// The `bitcoin` account (index 0) of a wallet imported from a `secp256k1`
  /// private key is a single-key account: it lists and spends the coins at
  /// the key's own P2WPKH, P2SH-P2WPKH and P2PKH addresses, with no HD
  /// children. [script] (`'p2wpkh'`, the default, `'p2wpkh-p2sh'` or
  /// `'p2pkh'`, e.g. an Electrum WIF's prefix) picks the address it shows
  /// and returns change to; it is refused for any other account.
  Future<Account> create({
    required String name,
    required String wallet,
    required String type,
    int? index,
    List<Map<String, dynamic>>? keys,
    String? derivation,
    String? script,
  }) async {
    final data = await _conn.request('Account', 'POST', {
      'Name': name,
      'Wallet': wallet,
      'Type': type,
      if (index != null) 'Index': index,
      if (keys != null) 'Keys': keys,
      if (derivation != null) 'Derivation': derivation,
      if (script != null) 'Script': script,
    });
    return Account.fromJson(data as Map<String, dynamic>);
  }

  /// Create a read-only ("view") account from an on-chain address or a
  /// BIP-32 extended public key (xpub, bitcoin-family only).
  ///
  /// View accounts have no wallet backing them and cannot sign. They are
  /// useful for watching a counterparty's address, auditing a paper wallet,
  /// or mirroring a hardware wallet's public tree.
  ///
  /// - Exactly one of [address] or [xpub] must be provided.
  /// - [xpub] is only valid for `type: 'bitcoin'`; it enables HD gap-limit
  ///   scans (balance, next receive address, etc.).
  /// - Plain-[address] view accounts query balance for that single address
  ///   only — no HD tree.
  Future<Account> createView({
    required String type,
    String name = '',
    String? address,
    String? xpub,
  }) async {
    if ((address == null || address.isEmpty) == (xpub == null || xpub.isEmpty)) {
      throw ArgumentError(
          'createView requires exactly one of address or xpub');
    }
    final data = await _conn.request('Account:createView', 'POST', {
      'Name': name,
      'Type': type,
      if (address != null) 'Address': address,
      if (xpub != null) 'Xpub': xpub,
    });
    return Account.fromJson(data as Map<String, dynamic>);
  }

  /// Update an account's name.
  Future<Account> update(String id, {required String name}) async {
    final data = await _conn.request('Account/$id', 'PATCH', {'Name': name});
    return Account.fromJson(data as Map<String, dynamic>);
  }

  /// Delete an account.
  Future<void> delete(String id) async {
    await _conn.request('Account/$id', 'DELETE');
  }

  /// Set an account as the current account.
  Future<void> setCurrent(String id) async {
    await _conn.request('Account/$id:setCurrent', 'POST');
  }

  /// Get the BIP-32 extended public key (xpub) for a Bitcoin-family account.
  Future<String> xpub(String id) async {
    final data = await _conn.request('Account/$id:xpub', 'POST');
    return (data as Map<String, dynamic>)['xpub'] as String;
  }

  /// Get the next clean (unused) address for a Bitcoin-family account.
  ///
  /// Queries the chain to determine the highest child index with activity,
  /// and returns the derived address at `lastI + 1`.
  ///
  /// [change] controls the derivation chain: false for receive (m/0/i),
  /// true for change (m/1/i). Defaults to receive.
  /// [network] is the network XUID; defaults to the current network.
  Future<NextAddress> nextAddress(
    String id, {
    bool change = false,
    String? network,
  }) async {
    final params = <String, dynamic>{'Change': change};
    if (network != null) params['Network'] = network;
    final data = await _conn.request('Account/$id:nextAddress', 'POST', params);
    return NextAddress.fromJson(data as Map<String, dynamic>);
  }

  /// The account's live native-currency asset (ETH/SOL/BTC/TRX): the
  /// balance fetched from the chain, keyed `<type>.<chainId>.NATIVE`.
  /// Computed, not persisted, so [Asset.id] is empty. Pass [convert] (USD,
  /// EUR, GBP, JPY) to populate the fiat fields.
  ///
  /// Read on [network] (a network id of the account's chain) when given,
  /// else on the current network if it is the account's chain, else on that
  /// chain's default network (Ethereum mainnet, Solana mainnet, …) — so a
  /// Solana account's SOL is readable while an EVM network is selected.
  /// `assets.list()` already includes this entry for the current account;
  /// use this to read one specific account's native balance.
  Future<Asset> nativeAsset(String id,
      {String? convert, String? network}) async {
    final data = await _conn.request('Account/$id:nativeAsset', 'POST', {
      if (convert != null) 'Currency': convert,
      if (network != null) 'Network': network,
    });
    return Asset.fromJson(Map<String, dynamic>.from(data as Map));
  }

  /// Sign an arbitrary message with the account's TSS key.
  ///
  /// [message] is the raw bytes to sign.
  /// [keys] is the list of TSS key descriptors (from wallet state).
  /// [mode] selects the signing scheme:
  ///   - `solana` → raw EdDSA; returns base58 signature.
  ///   - `evm` / `personal_sign` → EIP-191 personal_sign; returns 0x-hex.
  ///   - `raw` → signs bytes as-is (caller already hashed); returns base64.
  ///   - `null` → auto-picks `solana` for ed25519, `evm` for secp256k1.
  Future<SignedMessage> signMessage(
    String id, {
    required Uint8List message,
    required List<Map<String, dynamic>> keys,
    String? mode,
  }) async {
    final params = <String, dynamic>{
      'Message': base64.encode(message),
      'Keys': keys,
    };
    if (mode != null) params['Mode'] = mode;
    final data =
        await _conn.request('Account/$id:signMessage', 'POST', params);
    return SignedMessage.fromJson(Map<String, dynamic>.from(data as Map));
  }

  /// Sign EIP-712 [typedData] (the JSON) with an Ethereum account: 0x-hex
  /// 65-byte r‖s‖v. [keys] unlock a software wallet; a hardware wallet's
  /// account signs on its device (pass an empty list).
  Future<SignedMessage> signTypedData(
    String id, {
    required String typedData,
    required List<Map<String, dynamic>> keys,
  }) async {
    final data = await _conn.request('Account/$id:signTypedData', 'POST', {
      'TypedData': typedData,
      'Keys': keys,
    });
    return SignedMessage.fromJson(Map<String, dynamic>.from(data as Map));
  }

  /// The keys a view-only wallet of a Monero account is made from:
  /// `Address`, `ViewSecret`, `SpendPublic`, `ViewPublic` (hex), plus
  /// `Derivation`, `Path` and `AccountIndex`. The spend key is not returned.
  /// See docs/monero.md.
  Future<Map<String, dynamic>> moneroKeys(
    String id, {
    required List<Map<String, dynamic>> keys,
  }) async {
    final data = await _conn.request('Account/$id:moneroKeys', 'POST', {'Keys': keys});
    return Map<String, dynamic>.from(data as Map);
  }

  /// Answer the view-only wallet's output export (`export_outputs`, hex or
  /// base64) with the signed key images of those outputs. Returns
  /// `{KeyImages: {Hex, Base64}, Count}`, for its `import_key_images`.
  Future<Map<String, dynamic>> moneroKeyImages(
    String id, {
    required String outputs,
    required List<Map<String, dynamic>> keys,
  }) async {
    final data = await _conn.request(
        'Account/$id:moneroKeyImages', 'POST', {'Outputs': outputs, 'Keys': keys});
    return Map<String, dynamic>.from(data as Map);
  }

  /// What the view-only wallet's unsigned transaction set
  /// (`unsigned_monero_tx`, hex or base64) would send. Each transaction lists
  /// its `Outputs` (`Address`, `Amount`, and `Change` for those back to this
  /// account), the `Amount` leaving the account and the `Fee`. Amounts are
  /// piconero, as decimal strings. Show this to the user before
  /// [moneroSignTransfer].
  Future<Map<String, dynamic>> moneroDescribeTransfer(
    String id, {
    required String transfer,
    required List<Map<String, dynamic>> keys,
  }) async {
    final data = await _conn.request('Account/$id:moneroDescribeTransfer',
        'POST', {'Transfer': transfer, 'Keys': keys});
    return Map<String, dynamic>.from(data as Map);
  }

  /// Sign the unsigned transaction set. Returns what
  /// [moneroDescribeTransfer] shows plus each `TxId`, and `Signed`
  /// (`{Hex, Base64}`: the `signed_monero_tx` for the view-only wallet's
  /// `submit_transfer`). Pass [outputs], the wallet's full output export
  /// (`export_outputs all`), once it has imported key images.
  Future<Map<String, dynamic>> moneroSignTransfer(
    String id, {
    required String transfer,
    String? outputs,
    required List<Map<String, dynamic>> keys,
  }) async {
    final data = await _conn.request('Account/$id:moneroSignTransfer', 'POST', {
      'Transfer': transfer,
      if (outputs != null) 'Outputs': outputs,
      'Keys': keys,
    });
    return Map<String, dynamic>.from(data as Map);
  }

  /// Reveal the private key of one Solana, Ethereum or Tron account of a seed
  /// (mnemonic) wallet — the default account or a derived one — without
  /// exposing the wallet's recovery phrase: libwallet derives the key at the
  /// account's path and returns only that. The key is checked against the
  /// account's address before it is returned.
  ///
  /// [keys] is the wallet's single unlock [KeyDescription] (typically the
  /// Password used at import). MPC wallets, wallets imported from a private
  /// key (use `WalletApi.exportSecret`) and bitcoin accounts are refused.
  /// Gate this behind an explicit user confirmation.
  Future<AccountPrivateKey> exportPrivateKey(
    String id, {
    required List<KeyDescription> keys,
  }) async {
    final data = await _conn.request('Account/$id:exportPrivateKey', 'POST', {
      'Keys': keys.map((k) => k.toJson()).toList(),
    });
    return AccountPrivateKey.fromJson(Map<String, dynamic>.from(data as Map));
  }

  /// Sign a serialized Solana transaction (legacy or v0, e.g. a swap or dApp
  /// transaction). The account's signature goes into its own signer slot;
  /// the message and other signers' slots are left untouched, so a partially
  /// signed transaction can be co-signed. Returns the signed transaction.
  /// For EVM/Bitcoin sends use `TransactionApi.signAndSend`.
  Future<Uint8List> signTransaction(
    String id, {
    required Uint8List transaction,
    required List<Map<String, dynamic>> keys,
  }) async {
    final data = await _conn.request('Account/$id:signTransaction', 'POST', {
      'Transaction': base64.encode(transaction),
      'Keys': keys,
    });
    final signed = (data as Map)['transaction'] as String;
    return base64.decode(signed);
  }

  /// Sign a Solana transaction and broadcast it on the current network.
  /// Returns the broadcast signature (base58). Use
  /// [signAndSendTransactionWithReceipt] for local history warnings.
  Future<String> signAndSendTransaction(
    String id, {
    required Uint8List transaction,
    required List<Map<String, dynamic>> keys,
  }) async =>
      (await signAndSendTransactionWithReceipt(id,
              transaction: transaction, keys: keys))
          .id;

  /// Sign and broadcast a serialized Solana transaction once and return
  /// the signature, signed wire data and any local history warning.
  Future<AccountSendReceipt> signAndSendTransactionWithReceipt(
    String id, {
    required Uint8List transaction,
    required List<Map<String, dynamic>> keys,
  }) async {
    final data =
        await _conn.request('Account/$id:signAndSendTransaction', 'POST', {
      'Transaction': base64.encode(transaction),
      'Keys': keys,
    });
    return AccountSendReceipt._fromJson(data as Map, 'signature');
  }

  /// List all HD addresses (receive + change) that have seen any activity,
  /// plus the next clean address on each chain. Bitcoin-family accounts only.
  Future<AddressListing> allAddresses(String id, {String? network}) async {
    final params = <String, dynamic>{};
    if (network != null) params['Network'] = network;
    final data = await _conn.request(
        'Account/$id:allAddresses', 'POST', params.isNotEmpty ? params : null);
    return AddressListing.fromJson(data as Map<String, dynamic>);
  }

  /// Returns every receive-address format available for this account on
  /// the given Bitcoin-family network — Native SegWit / SegWit
  /// (legacy-compatible) / Legacy / etc., ordered by display
  /// preference (modern first). The first entry's [AddressFormat.address]
  /// matches what `Account.address` shows when this network is current.
  ///
  /// Use cases:
  /// - "Show my address as Native SegWit / Legacy" picker.
  /// - Display every shape a counterparty could send funds to so the
  ///   user knows their wallet sees them all (the backend's
  ///   modchain_* indexing watches every key type, so funds received
  ///   at any of these forms land in the same balance).
  ///
  /// Errors when the resolved network isn't a Bitcoin-family chain.
  /// [network] is the network XUID; defaults to the current network.
  Future<AddressFormatsResult> addressFormats(
    String id, {
    String? network,
  }) async {
    final params = <String, dynamic>{};
    if (network != null) params['Network'] = network;
    final data = await _conn.request(
        'Account/$id:addressFormats', 'POST', params.isNotEmpty ? params : null);
    return AddressFormatsResult.fromJson(data as Map<String, dynamic>);
  }

  /// Lists every spendable UTXO the Bitcoin-family account currently
  /// holds — across the receive (`m/0`) and change (`m/1`) chains —
  /// ordered largest amount first. Powers an "advanced coin
  /// selection" picker: show the user every output (with its source
  /// address, amount, script type, and HD path) and let them choose
  /// which to spend by passing the selected `txo` strings to
  /// [prepareTransaction] as `inputs` (or to
  /// `TransactionApi.signAndSend` in a transaction's `utxos` field).
  ///
  /// Errors when the resolved network isn't a Bitcoin-family chain.
  /// [network] is the network XUID; defaults to the current network.
  Future<BitcoinUTXOList> listUTXOs(
    String id, {
    String? network,
  }) async {
    final params = <String, dynamic>{};
    if (network != null) params['Network'] = network;
    final data = await _conn.request(
        'Account/$id:listUTXOs', 'POST', params.isNotEmpty ? params : null);
    return BitcoinUTXOList.fromJson(data as Map<String, dynamic>);
  }

  /// Plans a Bitcoin-family transfer (BTC, BCH, LTC, DOGE) without
  /// signing it, so the user can be shown exactly what will be signed:
  /// the inputs spent, the outputs (change included) and the fee.
  ///
  /// Pay [to] an [amount] in satoshi, or everything with [max], or
  /// several [outputs]. [feeRate] is in sat/vB; without it the node's
  /// estimate for [priority] (`low` / `medium` / `high`) is used.
  ///
  /// Coin control: [inputs] spends exactly those `"<txid>:<vout>"`
  /// outputs (from [listUTXOs]) and no other; [exclude] never spends
  /// those; [confirmedOnly] leaves unconfirmed outputs alone.
  ///
  /// Pass the result to [signAndSendPrepared] once the user confirms:
  /// that signs this very transaction, selecting nothing again.
  Future<PreparedBitcoinTransaction> prepareTransaction(
    String id, {
    String? to,
    BigInt? amount,
    bool max = false,
    List<BitcoinOutput>? outputs,
    int? feeRate,
    String? priority,
    List<String>? inputs,
    List<String>? exclude,
    bool confirmedOnly = false,
    String? network,
  }) async {
    final tx = <String, dynamic>{};
    if (outputs != null && outputs.isNotEmpty) {
      tx['Outputs'] = [
        for (final o in outputs)
          {'address': o.address, 'amount': o.amount.toString()}
      ];
    } else {
      if (to != null) tx['To'] = to;
      if (max) {
        tx['Amount'] = 'max';
      } else if (amount != null) {
        tx['Amount'] = amount.toString();
      }
    }
    if (feeRate != null) tx['FeeRate'] = feeRate;
    if (priority != null) tx['Priority'] = priority;
    if (inputs != null && inputs.isNotEmpty) tx['Inputs'] = inputs;
    if (exclude != null && exclude.isNotEmpty) tx['Exclude'] = exclude;
    if (confirmedOnly) tx['ConfirmedOnly'] = true;
    final params = <String, dynamic>{'Transaction': tx};
    if (network != null) params['Network'] = network;
    final data =
        await _conn.request('Account/$id:prepareTransaction', 'POST', params);
    return PreparedBitcoinTransaction.fromJson(data as Map<String, dynamic>);
  }

  /// Signs and broadcasts a transaction made by [prepareTransaction],
  /// exactly as prepared. Returns the transaction id. Use
  /// [signAndSendPreparedWithReceipt] for local history warnings.
  ///
  /// The prepared transaction states its fee; if its inputs or outputs
  /// were changed since, the request is refused and nothing is signed.
  Future<String> signAndSendPrepared(
    String id, {
    required PreparedBitcoinTransaction prepared,
    required List<Map<String, dynamic>> keys,
    String? network,
  }) async =>
      (await signAndSendPreparedWithReceipt(id,
              prepared: prepared, keys: keys, network: network))
          .id;

  /// Broadcast the reviewed Bitcoin-family plan and retain the full receipt.
  Future<AccountSendReceipt> signAndSendPreparedWithReceipt(
    String id, {
    required PreparedBitcoinTransaction prepared,
    required List<Map<String, dynamic>> keys,
    String? network,
  }) async {
    final params = <String, dynamic>{
      'Transaction': prepared.transaction,
      'Keys': keys,
    };
    if (network != null) params['Network'] = network;
    final data = await _conn.request(
        'Account/$id:signAndSendTransaction', 'POST', params);
    return AccountSendReceipt._fromJson(data as Map, 'txid');
  }
}

/// A successful account-level broadcast. Keep [id] even if local history
/// storage failed. Sending the payment again could duplicate it.
class AccountSendReceipt {
  /// The Solana signature or Bitcoin-family transaction ID.
  final String id;
  final String? persistenceWarning;
  final String? raw;

  /// Base58 for Solana, hex for Bitcoin-family transactions.
  final String? rawEncoding;

  AccountSendReceipt._fromJson(Map data, String idKey)
      : id = data[idKey] as String,
        persistenceWarning = data['persistenceWarning'] as String?,
        raw = data['raw'] as String?,
        rawEncoding = data['rawEncoding'] as String?;
}

/// One output to pay in [AccountApi.prepareTransaction].
class BitcoinOutput {
  /// Destination address, of the chain being spent.
  final String address;

  /// Amount in satoshi.
  final BigInt amount;

  const BitcoinOutput({required this.address, required this.amount});
}

/// An output of a [PreparedBitcoinTransaction].
class PreparedBitcoinOutput {
  /// Address paid.
  final String address;

  /// Amount in satoshi.
  final BigInt amount;

  /// True for the change coming back to the account.
  final bool isChange;

  /// For change, its path under the account (e.g. `"m/1/3"`).
  final String? path;

  const PreparedBitcoinOutput({
    required this.address,
    required this.amount,
    required this.isChange,
    this.path,
  });
}

/// An unsigned Bitcoin-family transaction, complete and ready to show:
/// the result of [AccountApi.prepareTransaction].
class PreparedBitcoinTransaction {
  /// The transaction as the signing requests take it. Pass it back
  /// unchanged ([AccountApi.signAndSendPrepared]).
  final Map<String, dynamic> transaction;

  /// Chain id (`"bitcoin"`, `"litecoin"`, `"dogecoin"`, `"bitcoin-cash"`,
  /// `"zcash"`).
  final String chain;

  /// The outputs being spent.
  final List<BitcoinUTXO> inputs;

  /// The outputs being created, change included.
  final List<PreparedBitcoinOutput> outputs;

  /// Satoshi going to someone else (every output that is not change).
  final BigInt amount;

  /// The fee in satoshi: the inputs less the outputs.
  final BigInt fee;

  /// Satoshi coming back to the account.
  final BigInt change;

  /// Total of the inputs, in satoshi.
  final BigInt total;

  /// Total of every spendable output the account holds, in satoshi.
  final BigInt available;

  /// The fee rate the plan was made at, in sat/vB.
  final int feeRate;

  /// Estimated virtual size of the signed transaction.
  final int vsize;

  const PreparedBitcoinTransaction({
    required this.transaction,
    required this.chain,
    required this.inputs,
    required this.outputs,
    required this.amount,
    required this.fee,
    required this.change,
    required this.total,
    required this.available,
    required this.feeRate,
    required this.vsize,
  });

  static BigInt _sats(dynamic v) =>
      v == null ? BigInt.zero : BigInt.parse(v.toString());

  factory PreparedBitcoinTransaction.fromJson(Map<String, dynamic> json) {
    final tx = (json['Transaction'] as Map).cast<String, dynamic>();
    return PreparedBitcoinTransaction(
      transaction: tx,
      chain: (json['Chain'] as String?) ?? '',
      inputs: [
        for (final u in (tx['UTXOs'] as List? ?? const []))
          BitcoinUTXO(
            txo: (u['txo'] as String?) ?? '',
            path: (u['path'] as String?) ?? '',
            amount: _sats(u['amount_sats']).toString(),
            script: (u['script'] as String?) ?? '',
            address: (u['address'] as String?) ?? '',
            height: (u['height'] as num?)?.toInt() ?? 0,
          )
      ],
      outputs: [
        for (final o in (tx['Outputs'] as List? ?? const []))
          PreparedBitcoinOutput(
            address: (o['address'] as String?) ?? '',
            amount: _sats(o['amount']),
            isChange: o['path'] != null,
            path: o['path'] as String?,
          )
      ],
      amount: _sats(json['Amount']),
      fee: _sats(json['Fee']),
      change: _sats(json['Change']),
      total: _sats(json['Total']),
      available: _sats(json['Available']),
      feeRate: (json['FeeRate'] as num?)?.toInt() ?? 0,
      vsize: (json['VSize'] as num?)?.toInt() ?? 0,
    );
  }
}

/// The next available HD address.
class NextAddress {
  /// Derived address.
  final String address;

  /// Derivation path under the account xpub (e.g. `m/0/5`).
  final String path;

  /// Child index within the chain.
  final int index;

  /// Chain: `receive` or `change`.
  final String chain;

  const NextAddress({
    required this.address,
    required this.path,
    required this.index,
    required this.chain,
  });

  factory NextAddress.fromJson(Map<String, dynamic> json) => NextAddress(
        address: json['address'] as String,
        path: json['path'] as String,
        index: json['index'] as int,
        chain: json['chain'] as String,
      );
}

/// One address entry in an HD address listing.
class HdAddress {
  /// Child index.
  final int index;

  /// Derived address.
  final String address;

  /// Derivation path (e.g. `m/0/3`).
  final String path;

  /// Whether this address has seen no activity yet.
  final bool clean;

  const HdAddress({
    required this.index,
    required this.address,
    required this.path,
    required this.clean,
  });

  factory HdAddress.fromJson(Map<String, dynamic> json) => HdAddress(
        index: json['index'] as int,
        address: json['address'] as String,
        path: json['path'] as String,
        clean: json['clean'] as bool,
      );
}

/// One receive-address format available for a Bitcoin-family account
/// on a specific chain. Returned by [AccountApi.addressFormats].
class AddressFormat {
  /// Stable script-type identifier: `"p2wpkh"` (Native SegWit),
  /// `"p2sh:p2wpkh"` (SegWit-wrapped, base58 address), `"p2pkh"`
  /// (Legacy). Use this when the UI needs to act on the format
  /// programmatically.
  final String kind;

  /// Human-facing label (`"Native SegWit"`, `"Legacy"`, `"CashAddr"`,
  /// …). Suitable for direct display in a picker.
  final String name;

  /// The formatted on-chain address string. Already chain-tagged
  /// (e.g. `"ltc1..."`, `"L..."`, `"bitcoincash:..."`).
  final String address;

  /// HD derivation suffix the address came from, relative to the
  /// account root. Currently always `"m/0/0"` (receive chain, index
  /// 0) — same path that drives `Account.address`.
  final String path;

  /// True for the format `Account.address` currently uses. Frontend
  /// can highlight this entry as the wallet's "primary" address.
  final bool isDefault;

  const AddressFormat({
    required this.kind,
    required this.name,
    required this.address,
    required this.path,
    required this.isDefault,
  });

  factory AddressFormat.fromJson(Map<String, dynamic> json) => AddressFormat(
        kind: json['kind'] as String,
        name: json['name'] as String,
        address: json['address'] as String,
        path: json['path'] as String,
        isDefault: (json['default'] as bool?) ?? false,
      );
}

/// Result of [AccountApi.addressFormats]: every receive-address shape
/// the account can render on a specific Bitcoin-family chain.
class AddressFormatsResult {
  /// The chain id the formats were rendered for (echoes the resolved
  /// network so callers don't have to re-look-up).
  final String chainId;

  /// Available formats, ordered by display preference (modern first).
  /// The first entry's [AddressFormat.isDefault] is always true.
  final List<AddressFormat> formats;

  const AddressFormatsResult({required this.chainId, required this.formats});

  factory AddressFormatsResult.fromJson(Map<String, dynamic> json) =>
      AddressFormatsResult(
        chainId: json['chainId'] as String,
        formats: (json['formats'] as List)
            .map((e) => AddressFormat.fromJson(e as Map<String, dynamic>))
            .toList(),
      );
}

/// One unspent output entry returned by [AccountApi.listUTXOs].
class BitcoinUTXO {
  /// On-chain reference, `"<txid>:<vout>"`. Pass this back in a
  /// transaction's `utxos` field to spend this specific output.
  final String txo;

  /// BIP32 derivation path under the account xpub
  /// (e.g. `"m/0/3"` receive #3, `"m/1/0"` change #0).
  final String path;

  /// Output value in the chain's smallest unit (satoshis), as a
  /// decimal string for big-int safety.
  final String amount;

  /// Locking-script type: `"p2wpkh"` (Native SegWit), `"p2pkh"`
  /// (Legacy), `"p2sh:p2wpkh"` (SegWit-wrapped).
  final String script;

  /// Address the output locks to (e.g. `"ltc1..."`, `"L..."`,
  /// `"bitcoincash:..."`). Empty when the path/script combination
  /// could not be rendered.
  final String address;

  /// Block height the output landed in. Zero when still unconfirmed.
  final int height;

  const BitcoinUTXO({
    required this.txo,
    required this.path,
    required this.amount,
    required this.script,
    required this.address,
    required this.height,
  });

  factory BitcoinUTXO.fromJson(Map<String, dynamic> json) => BitcoinUTXO(
        txo: (json['txo'] as String?) ?? '',
        path: (json['path'] as String?) ?? '',
        amount: (json['amount'] as String?) ?? '0',
        script: (json['script'] as String?) ?? '',
        address: (json['address'] as String?) ?? '',
        height: (json['height'] as num?)?.toInt() ?? 0,
      );
}

/// The Account:listUTXOs response shape.
class BitcoinUTXOList {
  /// Echoes the resolved network's chain id (e.g. `"litecoin"`,
  /// `"bitcoin"`).
  final String chainId;

  /// Available UTXOs sorted largest-amount-first.
  final List<BitcoinUTXO> utxos;

  const BitcoinUTXOList({required this.chainId, required this.utxos});

  factory BitcoinUTXOList.fromJson(Map<String, dynamic> json) =>
      BitcoinUTXOList(
        chainId: (json['chainId'] as String?) ?? '',
        utxos: (json['utxos'] as List?)
                ?.map((e) => BitcoinUTXO.fromJson(e as Map<String, dynamic>))
                .toList() ??
            const [],
      );
}

/// Full HD address listing for a Bitcoin-family account.
class AddressListing {
  /// Receive-chain addresses (m/0/*).
  final List<HdAddress> receive;

  /// Change-chain addresses (m/1/*).
  final List<HdAddress> change;

  const AddressListing({required this.receive, required this.change});

  factory AddressListing.fromJson(Map<String, dynamic> json) => AddressListing(
        receive: (json['receive'] as List)
            .map((e) => HdAddress.fromJson(e as Map<String, dynamic>))
            .toList(),
        change: (json['change'] as List)
            .map((e) => HdAddress.fromJson(e as Map<String, dynamic>))
            .toList(),
      );
}

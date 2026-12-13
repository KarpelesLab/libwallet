import 'amount.dart';
import 'key_description.dart';
import 'max_sendable_result.dart';

/// Typed builder for `Transaction:validate` and `Transaction:signAndSend` input.
///
/// All fields except [type] and [to] are optional and filled in by the backend
/// when possible (gas estimation, fee lookup, nonce selection, default asset
/// = native currency of the current network).
class UnsignedTransaction {
  /// Transaction type. Common values:
  /// - `transfer` — native currency transfer (EVM/Solana/Bitcoin)
  /// - `erc20_transfer` — ERC-20 token transfer
  /// - `bitcoin_transfer` — BTC-family transfer
  /// - `evm` — raw EVM call (set [data])
  final String type;

  /// Sender account ID (defaults to current account if omitted).
  final String? from;

  /// Recipient address or ENS/SNS name.
  final String to;

  /// Transfer amount. For native transfers use the native decimals;
  /// for ERC-20, use the token's decimals.
  final Amount? amount;

  /// Extra native value to attach (for contract calls that aren't pure
  /// transfers). Most users want [amount] instead.
  final Amount? value;

  /// Asset key or token XUID. Use `NATIVE` for a native transfer.
  final String? asset;

  /// Network ID (defaults to current network).
  final String? network;

  /// Hex-encoded calldata for raw EVM `evm`-type transactions.
  final String? data;

  /// Gas limit override. Leave null for auto-estimation.
  final int? gas;

  /// Legacy gas price, wei per gas (decimal string). Signed as given.
  /// With `format: 'eip1559'` it is taken as the max fee per gas.
  final String? gasPrice;

  /// EIP-1559 max fee per gas, wei (decimal string). Signed as given; when
  /// only this is set the tip comes from the node, capped at this value.
  final String? maxFeePerGas;

  /// EIP-1559 max priority (tip) fee per gas, wei (decimal string). Signed
  /// as given; when only this is set the max fee is the node's price plus
  /// this tip, so the tip can be paid. A tip above [maxFeePerGas] is
  /// refused.
  final String? maxPriorityFeePerGas;

  /// Nonce override. Leave null for auto.
  final int? nonce;

  /// Transaction format override: `legacy` or `eip1559`. Normally auto-selected.
  final String? format;

  /// EVM only — an EIP-2930 access list, signed as given (never dropped):
  /// with EIP-1559 fees the transaction is type 2 carrying it, with legacy
  /// pricing it becomes type 1 (EIP-2930) at the same gas price. Gas is
  /// estimated with it. At most 256 addresses and 2048 storage keys; a
  /// hardware wallet's account refuses a non-empty list.
  final List<EvmAccessListEntry>? accessList;

  /// Token-2022 fee in token units, withheld from [amount]. Supply the
  /// reviewed fee for a mint with a nonzero transfer fee. A changed fee
  /// requires another review before signing.
  final Amount? transferFee;

  /// Solana compute-unit limit. Unset for a plain SOL transfer, or 1000
  /// with a priority fee. The SPL default comes from a draft simulation
  /// with a margin and falls back to 30000 when unavailable.
  final int? computeUnitLimit;

  /// Solana only — compute-unit price in microlamports per CU.
  /// Set to 0 (or leave null) to let [priorityLevel] decide.
  final int? computeUnitPrice;

  /// Per-chain priority hint. Names are uniform across chains:
  /// `none`, `low`, `medium`, `high`.
  ///
  /// - **Solana**: the ComputeBudget priority fee (`low` = 25th
  ///   percentile of the fees recently paid for the accounts the
  ///   transfer writes, `medium` = 50th, `high` = 75th). Unset or
  ///   `none`: no priority fee. When [computeUnitPrice] is set, that
  ///   wins.
  /// - **Bitcoin-family**: the `estimatesmartfee` confirmation target
  ///   (`low` / `none` = 144 blocks, `medium` or unset = 6, `high` = 2).
  ///   When [bitcoinFeeRate] is set, that wins.
  /// - **EVM**: ignored — gas pricing comes from [maxFeePerGas] /
  ///   [maxPriorityFeePerGas] / [gasPrice].
  final String? priorityLevel;

  /// Bitcoin-family only — manual coin selection. When set on a
  /// `bitcoin_transfer` tx, the build path skips greedy auto-
  /// selection and uses exactly these `"<txid>:<vout>"` UTXOs as
  /// inputs (each verified against the account's current set;
  /// foreign or stale refs error out cleanly). Source the strings
  /// from `accounts.listUTXOs(...)` or
  /// `MaxSendableResult.bitcoinUtxos`. Empty / null preserves the
  /// auto-selection behaviour.
  final List<String>? utxos;

  /// Bitcoin-family only — pinned fee rate in sat/vB. When set
  /// (non-zero) on a `bitcoin_transfer` tx, the build path skips
  /// the `estimatesmartfee` RPC and uses this rate exactly. Pass
  /// back `MaxSendableResult.bitcoinFeeRate` here when sending
  /// max so the build's fee math is identical to what max
  /// computed against — otherwise estimate drift between the two
  /// calls will sometimes make the build reject with
  /// insufficient-funds. Zero / null preserves the auto behaviour.
  final int? bitcoinFeeRate;

  /// Tron only — the most a TRC-20 transfer may burn for energy, in sun
  /// (1 TRX = 1,000,000 sun). Null: 100 TRX. Only the energy actually
  /// used is charged; a transfer needing more fails on chain.
  final int? feeLimit;

  /// Signing keys — required only for `signAndSend`, ignored by `validate`.
  final List<SigningKey>? keys;

  const UnsignedTransaction({
    required this.type,
    required this.to,
    this.from,
    this.amount,
    this.value,
    this.asset,
    this.network,
    this.data,
    this.gas,
    this.gasPrice,
    this.maxFeePerGas,
    this.maxPriorityFeePerGas,
    this.nonce,
    this.format,
    this.accessList,
    this.transferFee,
    this.computeUnitLimit,
    this.computeUnitPrice,
    this.priorityLevel,
    this.utxos,
    this.bitcoinFeeRate,
    this.feeLimit,
    this.keys,
  });

  /// Convenience: build a "send the maximum amount" tx from a
  /// [MaxSendableResult]. Threads the inputs and fee rate that
  /// max-sendable computed against straight into the new tx so
  /// the build path's coin selection + fee math are identical to
  /// what produced [m.max]. Without this pinning, an
  /// `estimatesmartfee` drift between the two calls or a
  /// different greedy-selection outcome can make signAndSend
  /// reject the broadcast with insufficient-funds.
  ///
  /// Supply the same account, recipient and network used for the
  /// quote. The result identifies the Bitcoin family, and the caller
  /// selects the particular chain.
  ///
  /// ```dart
  /// const network = 'bitcoin.litecoin';
  /// final m = await client.transactions.maxSendable(
  ///   from: accountId, to: recipient, asset: '$network.NATIVE',
  /// );
  /// if (m.max.isZero) return;
  /// final tx = UnsignedTransaction.maxSend(
  ///   m, from: accountId, to: recipient, network: network,
  /// );
  /// await client.transactions.signAndSendSimple(tx, keys: keys);
  /// ```
  factory UnsignedTransaction.maxSend(
    MaxSendableResult m, {
    required String to,
    String? from,
    String? network,
  }) {
    if (m.chain != 'bitcoin') {
      throw ArgumentError(
          'UnsignedTransaction.maxSend supports bitcoin-family chains only '
          '(got chain="${m.chain}"). For EVM/Solana max-sends, use the '
          'regular UnsignedTransaction constructor with amount: m.max.');
    }
    return UnsignedTransaction(
      type: 'bitcoin_transfer',
      to: to,
      from: from,
      amount: m.max,
      network: network,
      utxos: m.bitcoinUtxos.isEmpty ? null : m.bitcoinUtxos,
      bitcoinFeeRate: m.bitcoinFeeRate > 0 ? m.bitcoinFeeRate : null,
    );
  }

  /// Convenience: create a simple native-currency transfer.
  factory UnsignedTransaction.transfer({
    required String to,
    required Amount amount,
    String? from,
    String? network,
  }) =>
      UnsignedTransaction(
        type: 'transfer',
        asset: 'NATIVE',
        to: to,
        from: from,
        amount: amount,
        network: network,
      );

  /// Convenience: create an ERC-20 token transfer.
  factory UnsignedTransaction.erc20Transfer({
    required String to,
    required Amount amount,
    required String tokenAsset,
    String? from,
    String? network,
  }) =>
      UnsignedTransaction(
        type: 'erc20_transfer',
        to: to,
        from: from,
        amount: amount,
        asset: tokenAsset,
        network: network,
      );

  /// Return a copy with [keys] populated. Used internally by `signAndSend`.
  UnsignedTransaction withKeys(List<SigningKey> k) => UnsignedTransaction(
        type: type,
        to: to,
        from: from,
        amount: amount,
        value: value,
        asset: asset,
        network: network,
        data: data,
        gas: gas,
        gasPrice: gasPrice,
        maxFeePerGas: maxFeePerGas,
        maxPriorityFeePerGas: maxPriorityFeePerGas,
        nonce: nonce,
        format: format,
        accessList: accessList,
        transferFee: transferFee,
        computeUnitLimit: computeUnitLimit,
        computeUnitPrice: computeUnitPrice,
        priorityLevel: priorityLevel,
        utxos: utxos,
        bitcoinFeeRate: bitcoinFeeRate,
        feeLimit: feeLimit,
        keys: k,
      );

  Map<String, dynamic> toJson() {
    final m = <String, dynamic>{'type': type, 'to': to};
    if (from != null) m['from'] = from;
    if (amount != null) m['amount'] = amount!.toJson();
    if (value != null) m['value'] = value!.toJson();
    if (asset != null) m['asset'] = asset;
    if (network != null) m['network'] = network;
    if (data != null) m['data'] = data;
    if (gas != null) m['gas'] = gas;
    if (gasPrice != null) m['gasPrice'] = gasPrice;
    if (maxFeePerGas != null) m['maxFeePerGas'] = maxFeePerGas;
    if (maxPriorityFeePerGas != null) {
      m['maxPriorityFeePerGas'] = maxPriorityFeePerGas;
    }
    if (nonce != null) m['nonce'] = nonce;
    if (format != null) m['format'] = format;
    if (accessList != null && accessList!.isNotEmpty) {
      m['accessList'] = accessList!.map((e) => e.toJson()).toList();
    }
    if (transferFee != null) m['transferFee'] = transferFee!.toJson();
    if (computeUnitLimit != null) m['computeUnitLimit'] = computeUnitLimit;
    if (computeUnitPrice != null) m['computeUnitPrice'] = computeUnitPrice;
    if (priorityLevel != null) m['priorityLevel'] = priorityLevel;
    if (utxos != null && utxos!.isNotEmpty) m['utxos'] = utxos;
    if (bitcoinFeeRate != null && bitcoinFeeRate! > 0) {
      m['bitcoinFeeRate'] = bitcoinFeeRate;
    }
    if (feeLimit != null && feeLimit! > 0) m['feeLimit'] = feeLimit;
    if (keys != null) m['Keys'] = keys!.map((k) => k.toJson()).toList();
    return m;
  }
}

/// One EIP-2930 access-list entry: a contract [address] and the
/// [storageKeys] (0x + 32 bytes each) of it the transaction pre-declares.
class EvmAccessListEntry {
  /// The contract address (0x-hex; mixed case must be a valid EIP-55
  /// checksum).
  final String address;

  /// Storage slots, each `0x` + 64 hex digits.
  final List<String> storageKeys;

  const EvmAccessListEntry({required this.address, this.storageKeys = const []});

  factory EvmAccessListEntry.fromJson(Map<String, dynamic> json) =>
      EvmAccessListEntry(
        address: json['address'] as String? ?? '',
        storageKeys: (json['storageKeys'] as List?)?.whereType<String>().toList() ??
            const [],
      );

  Map<String, dynamic> toJson() => {'address': address, 'storageKeys': storageKeys};
}

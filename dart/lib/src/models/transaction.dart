import 'dart:convert';
import 'dart:typed_data';

import 'amount.dart';
import 'transaction_simulation.dart' show Warning;

/// A blockchain transaction.
class Transaction {
  /// Unique identifier for this transaction.
  final String id;

  /// Transaction type: `transfer`, `evm`, `solana_transfer`, etc.
  final String type;

  /// Asset key this transaction operates on.
  final String asset;

  /// Sender address.
  final String from;

  /// Recipient address.
  final String to;

  /// Gas limit for EVM transactions.
  final int gas;

  /// Gas price as a decimal string (for legacy EVM transactions).
  final String? gasPrice;

  /// EIP-1559 fee and tip caps in wei per gas (decimal strings).
  final String? maxFeePerGas;
  final String? maxPriorityFeePerGas;

  /// Transaction fee amount.
  final Amount? fee;

  /// Token-2022 fee withheld from the SPL transfer in the mint's units.
  /// This is separate from the network [fee] paid in SOL.
  final Amount? transferFee;

  /// Net tokens received when the mint has a transfer fee schedule.
  final Amount? recipientAmount;

  /// SPL transfer compute budget and price in microlamports per unit.
  final int? computeUnitLimit;
  final int? computeUnitPrice;

  /// Sender nonce (sequence number).
  final int nonce;

  /// Transaction format: `legacy`, `eip2930` (legacy pricing with an
  /// access list) or `eip1559`.
  final String? format;

  /// Wire data. Software EVM sends use 0x-prefixed hex. History, Solana
  /// validation and other sends use base64. Prefer [rawBytes] for decoding.
  final String? raw;

  /// Either `hex` or `base64` when the backend specifies the wire encoding.
  final String? rawEncoding;

  /// A broadcast succeeded but saving it to local history failed. Use [hash]
  /// to track the payment and avoid broadcasting it again.
  final String? persistenceWarning;

  /// Decoded wire bytes. Absent when the provider has no raw transaction.
  Uint8List? get rawBytes {
    final encoded = raw;
    if (encoded == null || encoded.isEmpty) return null;
    final prefixed = encoded.startsWith('0x') || encoded.startsWith('0X');
    switch (rawEncoding ?? (prefixed ? 'hex' : 'base64')) {
      case 'base64':
        return base64Decode(encoded);
      case 'hex':
        final hex = prefixed ? encoded.substring(2) : encoded;
        if (hex.length.isOdd || hex.contains(RegExp(r'[^a-fA-F0-9]'))) {
          throw const FormatException('Invalid transaction hex');
        }
        final bytes = Uint8List(hex.length ~/ 2);
        for (var i = 0; i < bytes.length; i++) {
          bytes[i] = int.parse(hex.substring(2 * i, 2 * i + 2), radix: 16);
        }
        return bytes;
      default:
        throw FormatException('Unknown transaction encoding $rawEncoding');
    }
  }

  /// On-chain transaction hash.
  final String? hash;

  /// Block explorer URL for this transaction.
  final String? url;

  /// Network ID this transaction was broadcast on.
  final String? network;

  /// Token/asset transfer amount.
  final Amount? amount;

  /// Native currency value attached to the transaction. EVM approvals
  /// supply a quantity in wei, represented with exponent zero as in history.
  final Amount? value;

  /// Hex-encoded calldata (for smart contract calls).
  final String? data;

  /// Timestamp when the transaction was created.
  final DateTime? created;

  /// Opaque position in history. Pass the last row's cursor as `before`
  /// when requesting the next page, even when timestamps are identical.
  final String? cursor;

  /// Transaction amount converted to fiat currency.
  final Amount? fiatAmount;

  /// ISO 4217 fiat currency code for [fiatAmount].
  final String? fiatCurrency;

  const Transaction({
    required this.id,
    required this.type,
    required this.asset,
    required this.from,
    required this.to,
    required this.gas,
    this.gasPrice,
    this.maxFeePerGas,
    this.maxPriorityFeePerGas,
    this.fee,
    this.transferFee,
    this.recipientAmount,
    this.computeUnitLimit,
    this.computeUnitPrice,
    required this.nonce,
    this.format,
    this.raw,
    this.rawEncoding,
    this.persistenceWarning,
    this.cursor,
    this.hash,
    this.url,
    this.network,
    this.amount,
    this.value,
    this.data,
    this.created,
    this.fiatAmount,
    this.fiatCurrency,
  });

  factory Transaction.fromJson(Map<String, dynamic> json) {
    final type = json['type'] as String? ?? json['Type'] as String? ?? '';
    final value = json['value'] ?? json['Value'];
    return Transaction(
      id: json['id'] as String? ?? json['Id'] as String? ?? '',
      type: type,
      asset: json['asset'] as String? ?? json['Asset'] as String? ?? '',
      from: json['from'] as String? ?? json['From'] as String? ?? '',
      to: json['to'] as String? ?? json['To'] as String? ?? '',
      gas: json['gas'] as int? ?? json['Gas'] as int? ?? 0,
      gasPrice: json['gasPrice'] as String? ?? json['GasPrice'] as String?,
      maxFeePerGas:
          json['maxFeePerGas'] as String? ?? json['MaxFeePerGas'] as String?,
      maxPriorityFeePerGas: json['maxPriorityFeePerGas'] as String? ??
          json['MaxPriorityFeePerGas'] as String?,
      transferFee: json['transferFee'] != null
          ? Amount.fromJson(json['transferFee'])
          : null,
      recipientAmount: json['recipientAmount'] != null
          ? Amount.fromJson(json['recipientAmount'])
          : null,
      computeUnitLimit: json['computeUnitLimit'] as int?,
      computeUnitPrice: json['computeUnitPrice'] as int?,
      fee: json['fee'] != null
          ? Amount.fromJson(json['fee'])
          : json['Fee'] != null
              ? Amount.fromJson(json['Fee'])
              : null,
      nonce: json['nonce'] as int? ?? json['Nonce'] as int? ?? 0,
      format: json['format'] as String? ?? json['Format'] as String?,
      raw: json['raw'] as String? ?? json['Raw'] as String?,
      rawEncoding: json['rawEncoding'] as String?,
      persistenceWarning: json['persistenceWarning'] as String?,
      cursor: json['cursor'] as String?,
      hash: json['hash'] as String? ?? json['Hash'] as String?,
      url: json['url'] as String? ?? json['URL'] as String?,
      network:
          json['network'] as String? ?? json['Network'] as String?,
      amount: json['amount'] != null
          ? Amount.fromJson(json['amount'])
          : json['Amount'] != null
              ? Amount.fromJson(json['Amount'])
              : null,
      value: value == null
          ? null
          : type == 'evm' && value is String
              ? Amount(BigInt.parse(value, radix: 10), 0)
              : Amount.fromJson(value),
      data: json['data'] as String? ?? json['Data'] as String?,
      created: json['created'] != null
          ? DateTime.parse(json['created'] as String)
          : json['Created'] != null
              ? DateTime.parse(json['Created'] as String)
              : null,
      fiatAmount: json['fiat_amount'] != null
          ? Amount.fromJson(json['fiat_amount'])
          : json['FiatAmount'] != null
              ? Amount.fromJson(json['FiatAmount'])
              : null,
      fiatCurrency: json['fiat_currency'] as String? ??
          json['FiatCurrency'] as String?,
    );
  }
}


/// Structural validation result. [transaction] contains the validated type
/// and any fields filled by the builder, including unsigned bytes on Solana.
class TransactionValidation {
  final bool valid;
  final List<Warning> warnings;
  final Transaction transaction;
  final String? recentBlockhash;

  String get type => transaction.type;
  Amount? get transferFee => transaction.transferFee;
  Amount? get recipientAmount => transaction.recipientAmount;
  int? get computeUnitLimit => transaction.computeUnitLimit;
  int? get computeUnitPrice => transaction.computeUnitPrice;

  const TransactionValidation({
    required this.valid,
    required this.warnings,
    required this.transaction,
    this.recentBlockhash,
  });

  factory TransactionValidation.fromJson(Map<String, dynamic> json) =>
      TransactionValidation(
        valid: json['valid'] == true,
        warnings: [
          for (final warning in json['warnings'] as List? ?? const [])
            Warning.fromJson(Map<String, dynamic>.from(warning as Map)),
        ],
        transaction: Transaction.fromJson(json),
        recentBlockhash: json['recentBlockhash'] as String?,
      );
}

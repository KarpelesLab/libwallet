import 'amount.dart';

/// Result of `TransactionApi.simulate(...)`.
///
/// A flat per-tx view suitable for rendering an approval sheet. [fee] is
/// set on every chain whenever it can be priced; per-chain fields
/// ([gasEstimate], [logs], [bitcoinInputs] etc.) are optional and only
/// populated for the matching chain family.
class TransactionSimulation {
  /// Which chain this was simulated on: `evm`, `solana`, `bitcoin` (the
  /// whole Bitcoin family: BTC, LTC, BCH, DOGE, MONA), or `tron`.
  final String chain;

  /// True when the simulation failed — either the chain rejected the
  /// transaction (EVM revert, Solana logs err) or we couldn't parse it.
  /// Show a clear warning before letting the user approve.
  final bool willRevert;

  /// Human-readable failure reason. For EVM, this is the decoded
  /// `Error(string)` message (ERC-20 reverts, custom require strings).
  /// For Solana, the JSON-encoded `err` from `simulateTransaction`.
  final String? revertReason;

  /// High-level operation name when we can recognize the calldata shape:
  /// - `native_transfer` — plain coin send
  /// - `erc20_transfer` — ERC-20 `transfer(to, amount)` call
  /// - `erc20_approve`  — ERC-20 `approve(spender, amount)` call
  /// - `spl_transfer`   — Solana SPL token transfer
  /// - `unknown`        — arbitrary contract call (decoded selector only)
  /// - null             — no calldata and no amount (rare)
  final String? decodedMethod;

  /// Typed arguments for [decodedMethod]. Shape depends on the method:
  /// - `native_transfer`: `{to, amount}`
  /// - `erc20_transfer`:  `{token, to, amount}`  (token = the contract)
  /// - `erc20_approve`:   `{token, spender, amount}` (amount may be 2^256-1 for "unlimited")
  /// - `spl_transfer`:    `{token, to, amount}`  (token = the mint)
  /// - `unknown`:         `{selector, data}`
  final Map<String, dynamic> decodedArgs;

  /// Every transfer the simulated tx will cause, at any call depth.
  ///
  /// This is the anti-drainer signal: a dApp can send innocuous-looking
  /// calldata (e.g. `increaseAllowance` for a tiny amount) that triggers
  /// a massive Transfer event via a nested call. Showing the user every
  /// Effect catches that — the top-level [decodedMethod] alone does not.
  ///
  /// Populated on EVM chains via erigon's `debug_traceCall` with the
  /// `callTracer`. On nodes without `debug_*`, this list contains only
  /// the single effect corresponding to [decodedMethod] (if any).
  final List<Effect> effects;

  /// Native-balance deltas per address, from erigon's `prestateTracer`
  /// (diff mode). Values are signed decimal wei — negative means net
  /// spend (the sender pays gas + any native value attached).
  final List<BalanceChange> balanceChanges;

  /// Non-blocking advisories the approval UI should show.
  ///
  /// Codes are stable; match on [Warning.code] to drive UI copy /
  /// confirmation steps. See [Warning] for the code table.
  final List<Warning> warnings;

  /// The network fee, in the chain's native coin (ETH 18 decimals, SOL 9,
  /// BTC/LTC/BCH/DOGE 8, TRX 6), priced the way `signAndSend` will sign:
  ///
  /// - **EVM**: [gasLimit] × [gasPrice] — the gas limit and price the
  ///   signer sets (pinned `gas` / `gasPrice` / `maxFeePerGas`, else the
  ///   node's). An upper bound: EIP-1559 pays base fee + tip ≤
  ///   `maxFeePerGas`, and only the gas actually used is charged.
  /// - **Solana**: the signature fee and any priority fee in SOL.
  /// - **Bitcoin family**: [bitcoinFee] (the dry run's coin selection, or
  ///   a raw tx's inputs less its outputs).
  /// - **Tron**: the bandwidth, activation and energy the transfer burns;
  ///   see [maxFee].
  ///
  /// Null when it can't be priced (e.g. a raw tx that isn't the account's,
  /// or a transaction that will revert).
  final Amount? fee;

  /// Token-2022 fee withheld from the SPL transfer in the mint's units.
  /// This is separate from the network [fee] paid in SOL.
  final Amount? transferFee;

  /// Net tokens received when the mint has a transfer fee schedule.
  final Amount? recipientAmount;

  /// SPL transfer compute budget and price in microlamports per unit.
  final int? computeUnitLimit;
  final int? computeUnitPrice;

  /// Tron: the most the transaction can burn (a TRC-20 transfer's
  /// `feeLimit` plus bandwidth). Equals [fee] for TRX transfers, and is
  /// what [fee] falls back to when the node can't estimate the energy.
  final Amount? maxFee;

  // ── EVM ────────────────────────────────────────────────────
  /// Gas the call used in the simulation (trace), or `eth_estimateGas`.
  final int? gasEstimate;

  /// The gas limit the signer would set: the pinned `gas`, else
  /// `eth_estimateGas`.
  final int? gasLimit;

  /// Wei per gas the signer would sign with, decimal: `maxFeePerGas`
  /// (EIP-1559) or `gasPrice` (legacy).
  final String? gasPrice;

  /// EIP-1559 priority fee (wei per gas, decimal). Null for legacy txs.
  final String? maxPriorityFeePerGas;

  // ── Tron ───────────────────────────────────────────────────
  /// Energy a TRC-20 call needs, from `triggerconstantcontract`.
  final int? energyEstimate;

  /// The TRC-20 transfer's energy cap, in sun.
  final int? feeLimit;

  // ── Solana ─────────────────────────────────────────────────

  /// Solana simulation logs (program output lines).
  final List<String>? logs;

  /// Solana compute-unit budget consumed by the simulated tx.
  final int? unitsConsumed;

  // ── Bitcoin ────────────────────────────────────────────────
  /// Decoded or planned inputs. In a *dry-run* preview (an
  /// unsigned `bitcoin_transfer` simulated before build) each
  /// entry has `amount`, `address`, and `path` populated so the
  /// approval UI can render "spend ltc1...XX (m/0/3) — 0.05 LTC".
  /// In a *post-build* sim (decoded from `tx.raw`) only `txid` /
  /// `vout` are present because the prev-utxo lookup costs an
  /// RPC roundtrip per input.
  final List<BitcoinIO>? bitcoinInputs;

  /// Planned or decoded outputs. The dry-run preview includes the
  /// recipient first, then the change output (if any) — both with
  /// resolved [BitcoinIO.address]. Decode-from-raw sims surface
  /// the raw hex script in `script` and leave `address` empty.
  final List<BitcoinIO>? bitcoinOutputs;

  /// Fee in satoshi. Always populated in a dry-run preview that can be
  /// funded. Post-build sims compute it when every input is one of the
  /// `from` account's coins (inputs less outputs), else use the
  /// caller's `tx.fee`.
  final int? bitcoinFee;

  /// The fee rate (sat/vB) a dry-run preview priced at — the pinned
  /// `bitcoinFeeRate`, else the node's estimate for `priorityLevel`.
  final int? bitcoinFeeRate;

  /// Change amount returned to the account in a dry-run preview
  /// (satoshis). Zero when the spend has no change output —
  /// either the user is sending the exact amount or the change
  /// fell below the dust threshold and was added to the fee.
  final int? bitcoinChange;

  /// Estimated transaction vsize in vbytes. Dry-run previews
  /// compute it from the planned inputs / outputs (so [bitcoinFee] is
  /// [bitcoinFeeRate] × this, plus any dust change); post-build sims
  /// report `len(raw)`.
  final int? bitcoinVSize;

  const TransactionSimulation({
    required this.chain,
    required this.willRevert,
    this.revertReason,
    this.decodedMethod,
    this.decodedArgs = const {},
    this.effects = const [],
    this.balanceChanges = const [],
    this.warnings = const [],
    this.gasEstimate,
    this.gasLimit,
    this.gasPrice,
    this.maxPriorityFeePerGas,
    this.fee,
    this.transferFee,
    this.recipientAmount,
    this.computeUnitLimit,
    this.computeUnitPrice,
    this.maxFee,
    this.energyEstimate,
    this.feeLimit,
    this.logs,
    this.unitsConsumed,
    this.bitcoinInputs,
    this.bitcoinOutputs,
    this.bitcoinFee,
    this.bitcoinFeeRate,
    this.bitcoinChange,
    this.bitcoinVSize,
  });

  factory TransactionSimulation.fromJson(Map<String, dynamic> json) {
    List<BitcoinIO>? parseIOs(dynamic v) {
      if (v is! List) return null;
      return v
          .whereType<Map>()
          .map((e) => BitcoinIO.fromJson(Map<String, dynamic>.from(e)))
          .toList();
    }

    List<Effect> parseEffects(dynamic v) {
      if (v is! List) return const [];
      return v
          .whereType<Map>()
          .map((e) => Effect.fromJson(Map<String, dynamic>.from(e)))
          .toList();
    }

    List<BalanceChange> parseBalanceChanges(dynamic v) {
      if (v is! List) return const [];
      return v
          .whereType<Map>()
          .map((e) => BalanceChange.fromJson(Map<String, dynamic>.from(e)))
          .toList();
    }

    List<Warning> parseWarnings(dynamic v) {
      if (v is! List) return const [];
      return v
          .whereType<Map>()
          .map((e) => Warning.fromJson(Map<String, dynamic>.from(e)))
          .toList();
    }

    return TransactionSimulation(
      chain: (json['chain'] as String?) ?? '',
      willRevert: json['willRevert'] == true,
      revertReason: json['revertReason'] as String?,
      decodedMethod: json['decodedMethod'] as String?,
      decodedArgs: json['decodedArgs'] is Map
          ? Map<String, dynamic>.from(json['decodedArgs'] as Map)
          : const <String, dynamic>{},
      effects: parseEffects(json['effects']),
      balanceChanges: parseBalanceChanges(json['balanceChanges']),
      warnings: parseWarnings(json['warnings']),
      gasEstimate: (json['gasEstimate'] as num?)?.toInt(),
      gasLimit: (json['gasLimit'] as num?)?.toInt(),
      gasPrice: json['gasPrice'] as String?,
      maxPriorityFeePerGas: json['maxPriorityFeePerGas'] as String?,
      transferFee: json['transferFee'] != null
          ? Amount.fromJson(json['transferFee'])
          : null,
      recipientAmount: json['recipientAmount'] != null
          ? Amount.fromJson(json['recipientAmount'])
          : null,
      computeUnitLimit: json['computeUnitLimit'] as int?,
      computeUnitPrice: json['computeUnitPrice'] as int?,
      fee: json['fee'] != null ? Amount.fromJson(json['fee']) : null,
      maxFee: json['maxFee'] != null ? Amount.fromJson(json['maxFee']) : null,
      energyEstimate: (json['energyEstimate'] as num?)?.toInt(),
      feeLimit: (json['feeLimit'] as num?)?.toInt(),
      logs: (json['logs'] as List?)?.whereType<String>().toList(),
      unitsConsumed: (json['unitsConsumed'] as num?)?.toInt(),
      bitcoinInputs: parseIOs(json['bitcoinInputs']),
      bitcoinOutputs: parseIOs(json['bitcoinOutputs']),
      bitcoinFee: (json['bitcoinFee'] as num?)?.toInt(),
      bitcoinFeeRate: (json['bitcoinFeeRate'] as num?)?.toInt(),
      bitcoinChange: (json['bitcoinChange'] as num?)?.toInt(),
      bitcoinVSize: (json['bitcoinVSize'] as num?)?.toInt(),
    );
  }

  bool get isEvm => chain == 'evm';
  bool get isSolana => chain == 'solana';
  bool get isBitcoin => chain == 'bitcoin';
  bool get isTron => chain == 'tron';
}

/// One observable transfer the simulated tx will cause. Sourced from
/// erigon's `debug_traceCall` callTracer — every ERC-20 Transfer /
/// Approval event and every value-carrying CALL / CREATE at any depth.
class Effect {
  /// `native_transfer` | `erc20_transfer` | `erc20_approve` |
  /// `spl_transfer` | `trc20_transfer`.
  final String type;

  /// ERC-20 token contract address, or the SPL mint. Empty for native
  /// transfers.
  final String token;

  /// Sender: lowercase hex address (EVM) or base58 owner (Solana).
  final String from;

  /// Lowercase hex address. For `erc20_approve`, this is the spender.
  final String to;

  /// Unsigned decimal integer string (wei or token base units).
  final String amount;

  const Effect({
    required this.type,
    this.token = '',
    required this.from,
    required this.to,
    required this.amount,
  });

  factory Effect.fromJson(Map<String, dynamic> json) => Effect(
        type: (json['type'] as String?) ?? '',
        token: (json['token'] as String?) ?? '',
        from: (json['from'] as String?) ?? '',
        to: (json['to'] as String?) ?? '',
        amount: (json['amount'] as String?) ?? '0',
      );

  bool get isNative => type == 'native_transfer';
  bool get isErc20Transfer => type == 'erc20_transfer';
  bool get isErc20Approve => type == 'erc20_approve';
}

/// Signed native-balance delta for one address across the simulation.
/// Negative means the address lost balance (paid gas, sent value, etc.).
class BalanceChange {
  final String address;

  /// Signed decimal integer string (wei for EVM).
  final String delta;

  const BalanceChange({required this.address, required this.delta});

  factory BalanceChange.fromJson(Map<String, dynamic> json) => BalanceChange(
        address: (json['address'] as String?) ?? '',
        delta: (json['delta'] as String?) ?? '0',
      );

  /// True if this address lost native balance.
  bool get isLoss => delta.startsWith('-');
}

/// One input or output of a bitcoin-family transaction.
class BitcoinIO {
  /// Recipient / sender address if resolvable from the script. Empty
  /// for non-standard scripts — fall back to [script].
  final String address;

  /// Amount in satoshi. Always populated in dry-run previews;
  /// post-build sims only fill it for outputs (inputs would need a
  /// per-prev-txo RPC lookup the decode-only path skips).
  final int amount;

  /// Hex-encoded script pubkey. Non-empty for non-standard scripts.
  final String script;

  /// Previous txid (big-endian hex) — inputs only.
  final String txid;

  /// Previous output index — inputs only.
  final int vout;

  /// BIP32 derivation path the input belongs to (e.g. `"m/0/3"`,
  /// `"m/1/0"`). Only populated by the dry-run preview; lets the
  /// approval UI flag when a change UTXO is being spent.
  final String path;

  const BitcoinIO({
    this.address = '',
    this.amount = 0,
    this.script = '',
    this.txid = '',
    this.vout = 0,
    this.path = '',
  });

  factory BitcoinIO.fromJson(Map<String, dynamic> json) => BitcoinIO(
        address: (json['address'] as String?) ?? '',
        amount: (json['amount'] as num?)?.toInt() ?? 0,
        script: (json['script'] as String?) ?? '',
        txid: (json['txid'] as String?) ?? '',
        vout: (json['vout'] as num?)?.toInt() ?? 0,
        path: (json['path'] as String?) ?? '',
      );
}

/// Severity bucket for a [Warning].
class WarningSeverity {
  /// Purely informational — show for context, don't require
  /// confirmation.
  static const String info = 'info';

  /// Something surprising the user should confirm before signing.
  static const String warn = 'warn';

  /// The transaction is guaranteed to fail; the app should refuse
  /// to sign it.
  static const String block = 'block';
}

/// One advisory about a pending transaction surfaced by
/// `Transaction:simulate`.
///
/// Stable [code] values (match on these for UI copy / affordances):
///
/// - `recipient_is_contract` (severity `warn`) — EVM: sending native
///   currency to a contract address. Funds can be permanently lost
///   if the contract has no payable fallback.
/// - `token_transfer_fee` (severity `warn`) — the Token-2022 mint withholds
///   a fee from the recipient.
/// - `recipient_new_account` (severity `info`) — Solana / Tron: recipient
///   account doesn't exist yet and will be created by this transfer
///   (on Tron that costs an extra 1 TRX, included in the fee).
/// - `erc20_approve_unlimited` (severity `warn`) — EVM: approve call
///   grants effectively unlimited allowance (top bit set). Classic
///   drainer vector.
/// - `net_loss_exceeds_amount` (severity `warn`) — EVM: simulated
///   native-balance loss is greater than the intended transfer
///   amount plus fees. Suggests the tx does more than it declares.
/// - `priority_fee_recommended` (severity `info`) — Solana: network
///   congestion suggests adding a compute-unit price.
class Warning {
  /// Stable machine-readable code.
  final String code;

  /// One of [WarningSeverity] constants: `info`, `warn`, or `block`.
  final String severity;

  /// Human-readable description. Suitable for showing to users but
  /// apps generally customize copy based on [code].
  final String message;

  /// Which input field this warning refers to, if any. One of
  /// `to`, `amount`, `fee`, or empty.
  final String field;

  const Warning({
    required this.code,
    required this.severity,
    required this.message,
    this.field = '',
  });

  factory Warning.fromJson(Map<String, dynamic> json) => Warning(
        code: (json['code'] as String?) ?? '',
        severity: (json['severity'] as String?) ?? WarningSeverity.warn,
        message: (json['message'] as String?) ?? '',
        field: (json['field'] as String?) ?? '',
      );

  bool get isInfo => severity == WarningSeverity.info;
  bool get isWarn => severity == WarningSeverity.warn;
  bool get isBlocking => severity == WarningSeverity.block;
}

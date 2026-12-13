import '../client/transport.dart';
import '../client/response.dart';
import '../models/address_validation.dart';
import '../models/key_description.dart';
import '../models/max_sendable_result.dart';
import '../models/transaction.dart';
import '../models/transaction_simulation.dart';
import '../models/unsigned_transaction.dart';

/// Transaction creation, validation, signing, and history.
class TransactionApi {
  final Transport _conn;

  TransactionApi(this._conn);

  /// List transactions, newest first.
  ///
  /// Filter by sender [from] (account ID or address) or [network] (network
  /// ID or chain key), or combine both. Set [convert] to a fiat currency
  /// code such as `USD` for rows with an identifiable asset and a quote.
  ///
  /// Pass the last row's [Transaction.cursor] as [before] to continue.
  /// An RFC3339 timestamp is also accepted as an exclusive cutoff. A cursor
  /// preserves equal timestamps and nanosecond precision. [limit] defaults
  /// to 50 and is capped at 200.
  ///
  /// ```dart
  /// final history = <Transaction>[];
  /// String? before;
  /// while (true) {
  ///   final page = await client.transactions.list(limit: 50, before: before);
  ///   history.addAll(page);
  ///   if (page.length < 50 || page.last.cursor == null) break;
  ///   before = page.last.cursor;
  /// }
  /// ```
  Future<List<Transaction>> list({
    String? from,
    String? network,
    String? convert,
    String? before,
    int? limit,
  }) async {
    final params = <String, dynamic>{};
    if (from != null) params['From'] = from;
    if (network != null) params['Network'] = network;
    if (convert != null) params['_convert'] = convert;
    if (before != null) params['before'] = before;
    if (limit != null) params['limit'] = limit;
    final data = await _conn.request(
        'Transaction', 'GET', params.isNotEmpty ? params : null);
    if (data == null) return [];
    return (data as List)
        .map((e) => Transaction.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  /// Get a transaction by ID.
  Future<Transaction> get(String id) async {
    final data = await _conn.request('Transaction/$id', 'GET');
    return Transaction.fromJson(data as Map<String, dynamic>);
  }

  /// Validate a transaction without signing. Invalid input throws a
  /// [LibwalletException]. For EVM the result contains the validated
  /// transaction type. Use [simulate] to estimate gas and fees.
  ///
  /// On Solana the unsigned transfer is built: the result carries the
  /// resolved `amount`, the `fee`, and `raw` — the base64 wire tx with an
  /// empty signature slot.
  ///
  /// Use [validateDetailed] to inspect warnings and the recent blockhash.
  Future<Transaction> validate(UnsignedTransaction tx) async =>
      (await validateDetailed(tx)).transaction;

  /// Validate and keep any warnings, including missing EVM checksums.
  /// Invalid input throws a [LibwalletException].
  Future<TransactionValidation> validateDetailed(UnsignedTransaction tx) async {
    final data = await _conn.request('Transaction:validate', 'POST', tx.toJson());
    return TransactionValidation.fromJson(data as Map<String, dynamic>);
  }

  /// Simulate a transaction — returns a structured preview the approval
  /// UI can show before the user signs. Every chain reports the network
  /// [TransactionSimulation.fee] it can price, the way `signAndSend` will
  /// sign. Per chain:
  ///
  /// - **EVM**: runs `eth_call` against the current network. On revert,
  ///   decodes the standard `Error(string)` payload into
  ///   [TransactionSimulation.revertReason]. On success, reports the gas
  ///   used ([TransactionSimulation.gasEstimate]) and the fee: the gas
  ///   limit the signer sets × its gas price.
  ///   Call data is ABI-decoded for common shapes (ERC-20
  ///   transfer/approve) and surfaced as [decodedMethod] + [decodedArgs].
  /// - **Solana**: wraps `simulateTransaction`. Returns the program
  ///   logs, compute-unit usage, and any error. Routed by the tx's
  ///   `network` or the [UnsignedTransaction.from] account's chain, so a
  ///   plain `type: 'transfer'` works. libwallet builds the unsigned
  ///   transfer from `from`/`to`/`amount`/`asset` (native SOL, or SPL for
  ///   a mint asset — creating the recipient's token account when
  ///   needed) and also reports its [TransactionSimulation.fee],
  ///   `effects` and a `recipient_new_account` warning.
  ///   For Token-2022 mints with a fee schedule, display the gross token
  ///   amount, [TransactionSimulation.transferFee] and
  ///   [TransactionSimulation.recipientAmount] separately from the SOL
  ///   network fee. Pass the reviewed token fee as
  ///   [UnsignedTransaction.transferFee] when signing. A nonzero fee
  ///   needs explicit approval, and a changed fee requires a new preview.
  ///   To keep the previewed priority fee, copy the compute limit and
  ///   price to the request and omit `priorityLevel` when the price is zero.
  /// - **Bitcoin family** (BTC, LTC, BCH, DOGE, MONA — the `network`):
  ///   an unsigned `to`/`amount` transfer is dry-run — the `from`
  ///   account's coins are selected by the same planner the signer uses
  ///   — returning inputs, the recipient and change outputs, the fee and
  ///   fee rate, so the UI can render "send X BTC to addr, change Y BTC
  ///   back to self, fee Z". A built `raw` tx is decoded instead.
  /// - **Tron**: TRX and TRC-20 transfers, priced from bandwidth,
  ///   recipient activation and (TRC-20) the energy the call needs.
  Future<TransactionSimulation> simulate(UnsignedTransaction tx) async {
    final data = await _conn.request('Transaction:simulate', 'POST', tx.toJson());
    return TransactionSimulation.fromJson(data as Map<String, dynamic>);
  }

  /// Check an EVM address the way every libwallet signer does
  /// (`Address:validate`), so a send form can refuse a bad EIP-55
  /// checksum before anything is built and warn about an address
  /// written without one. [chain] is `evm` (the only one supported).
  Future<AddressValidation> validateAddress(
    String address, {
    String chain = 'evm',
  }) async {
    final data = await _conn.request('Address:validate', 'POST', {
      'Address': address,
      'Chain': chain,
    });
    return AddressValidation.fromJson(Map<String, dynamic>.from(data as Map));
  }

  /// Sign and send a transaction. Yields progress, then the final signed
  /// and broadcast transaction.
  Stream<ProgressOr<Transaction>> signAndSend(UnsignedTransaction tx) async* {
    final stream = _conn.send('Transaction:signAndSend', 'POST', tx.toJson());
    await for (final resp in stream) {
      if (resp.isError) throw LibwalletException.fromResponse(resp);
      if (resp.isProgress) {
        final d = resp.data as Map<String, dynamic>;
        yield Progress((d['progress'] as num?)?.toDouble() ?? 0.0);
      } else {
        yield Complete(Transaction.fromJson(resp.data as Map<String, dynamic>));
      }
    }
  }

  /// Convenience: sign and send, returning only the final transaction
  /// (no progress events). [keys] is inlined into the request payload.
  ///
  /// For SPL transfers, give the recipient's wallet address. The builder
  /// derives its associated token account. Here `confirmPayment` is the
  /// app's approval screen. Show the fixed gross [tx] amount, the token
  /// deduction, net recipient amount and SOL fee before accepting.
  ///
  /// ```dart
  /// final draft = UnsignedTransaction(
  ///   type: 'transfer', from: accountId, to: ownerAddress,
  ///   asset: 'solana.mainnet.$mint', network: 'solana.mainnet',
  ///   amount: tokenAmount, priorityLevel: 'medium',
  /// );
  /// final quote = await client.transactions.simulate(draft);
  /// if (quote.willRevert || !await confirmPayment(draft, quote)) return;
  /// final approved = UnsignedTransaction(
  ///   type: draft.type, from: draft.from, to: draft.to,
  ///   asset: draft.asset, network: draft.network, amount: draft.amount,
  ///   transferFee: quote.transferFee,
  ///   computeUnitPrice: quote.computeUnitPrice,
  ///   computeUnitLimit: quote.computeUnitLimit,
  /// );
  /// await client.transactions.signAndSendSimple(approved, keys: keys);
  /// ```
  ///
  /// If the mint's fee changes between review and signing, start again
  /// with [simulate]. The signed Token-2022 instruction also checks the
  /// fee on chain, including across an epoch boundary.
  Future<Transaction> signAndSendSimple(
    UnsignedTransaction tx, {
    required List<SigningKey> keys,
  }) async {
    final data = await _conn.request(
        'Transaction:signAndSend', 'POST', tx.withKeys(keys).toJson());
    return Transaction.fromJson(data as Map<String, dynamic>);
  }

  /// Refresh history for the current account and network. The request
  /// completes after the sweep and reports `started`, `provider`, and the
  /// number of new rows in `count`, or a `reason` when no sweep ran.
  ///
  /// Each call processes up to 40 pages per address. Another call resumes
  /// a longer or interrupted sweep. A completed sweep starts from the
  /// newest page on the next refresh. Bitcoin scans receive and change
  /// addresses, or the supported addresses of an imported single key.
  ///
  /// [rpc] optionally selects a history endpoint for this request only.
  Future<Map<String, dynamic>> backfill({String? rpc}) async {
    final data = await _conn.request('Transaction:backfill', 'POST', {
      if (rpc != null) 'RPC': rpc,
    });
    return Map<String, dynamic>.from(data as Map);
  }

  /// Compute the maximum amount sendable from [from] (an account id or
  /// address; the current account when omitted) in the given
  /// [asset], accounting for network fees and, on Solana, the
  /// rent-exempt minimums the sender must retain and a new recipient
  /// must receive.
  ///
  /// [asset] is the canonical asset key returned by `Asset:list`
  /// (e.g. `"evm.1.NATIVE"`, `"solana.mainnet.<mint>"`). The
  /// network is derived from the `"<type>.<chainId>."` prefix; when
  /// [asset] is omitted or bare `"NATIVE"`, the current network's
  /// native currency is used.
  ///
  /// **Native assets** (SOL / ETH / BTC) reserve the network fee
  /// and (on Solana) the rent-exempt minimums from [max] so the
  /// returned value is immediately usable as a transfer/swap input.
  ///
  /// **Token assets** (ERC-20 / SPL) return [max] equal to the full
  /// on-chain token balance. The sender pays network fees separately.
  /// A Token-2022 transfer fee can reduce the amount the recipient
  /// keeps. Use [simulate] to see that deduction before approval. The
  /// returned [fee] reports the *native-currency* fee a token
  /// transfer would cost (different decimals from [max]); use it to
  /// warn when the user lacks enough native to cover the transfer.
  ///
  /// Bitcoin-family chains have no token model; passing a non-native
  /// [asset] on a Bitcoin network returns an error.
  ///
  /// Pass [to] on Solana native transfers to detect a brand-new
  /// recipient — when the recipient account doesn't exist yet, the
  /// returned [max] is reduced so the transfer can fund it to
  /// rent-exemption. On EVM and Bitcoin [to] is ignored in v1.
  ///
  /// **Bitcoin "send max" requires pinning** the inputs and fee
  /// rate this call computed against — otherwise the eventual
  /// `signAndSend` can fail with insufficient-funds (different
  /// `estimatesmartfee` reading, different greedy-selection
  /// outcome). The result carries `bitcoinUtxos` + `bitcoinFeeRate`
  /// for that purpose. Easiest path is the convenience constructor:
  ///
  /// ```dart
  /// final m = await client.transactions.maxSendable(asset: 'bitcoin.litecoin.NATIVE');
  /// final tx = UnsignedTransaction.maxSend(m, to: recipient);
  /// await client.transactions.signAndSendSimple(tx, keys: keys);
  /// ```
  ///
  /// Or build the [UnsignedTransaction] manually and pass
  /// `utxos: m.bitcoinUtxos` + `bitcoinFeeRate: m.bitcoinFeeRate`.
  ///
  /// [priority] selects how aggressive the fee budget is (cheap and
  /// slow vs expensive and fast). Bitcoin: maps to
  /// `estimatesmartfee`'s confirmation target (`"low"` = 144 blocks,
  /// `""` / `"medium"` = 6, `"high"` = 2). EVM and Solana ignore it
  /// here; the existing per-tx priority controls there are
  /// unchanged. Call this twice with different priorities to show
  /// the user a "cheap vs fast" comparison; pair the chosen result
  /// with [UnsignedTransaction.maxSend] (or hand-thread the
  /// pinned utxos + fee rate) so the eventual send uses the same
  /// fee budget.
  /// [data] is the 0x-prefixed hex calldata of the tx the caller
  /// intends to send. Only meaningful for EVM. With it, maxSendable
  /// runs `eth_estimateGas` with the calldata to get the contract's
  /// actual gas cost — necessary for previews of native swaps where
  /// the default 21000 would under-reserve. Empty falls back to the
  /// 21000 EOA-transfer default. Pair with [to] (the contract
  /// address — usually the swap router).
  ///
  /// **Better than computing max upfront: pass [Amount.max] as
  /// `Transaction.amount` directly.** libwallet's build path resolves
  /// it at signAndSend time using the actual tx contents, so there's
  /// no race between `maxSendable` and the broadcast. Use this
  /// `maxSendable` call only for previews where the user needs to see
  /// the number before committing to build the tx.
  Future<MaxSendableResult> maxSendable({
    String? from,
    String? to,
    String? asset,
    String? priority,
    String? data,
  }) async {
    final params = <String, dynamic>{};
    if (from != null) params['from'] = from;
    if (to != null) params['to'] = to;
    if (asset != null) params['asset'] = asset;
    if (priority != null) params['priority'] = priority;
    if (data != null) params['data'] = data;
    final res = await _conn.request(
        'Transaction:maxSendable', 'POST', params.isNotEmpty ? params : null);
    return MaxSendableResult.fromJson(res as Map<String, dynamic>);
  }

  /// Delete transactions. Optionally filter by account (From) or network.
  /// With no parameters, deletes ALL transaction history.
  Future<void> delete({String? id, String? from, String? network}) async {
    if (id != null) {
      await _conn.request('Transaction/$id', 'DELETE');
    } else {
      final params = <String, dynamic>{};
      if (from != null) params['From'] = from;
      if (network != null) params['Network'] = network;
      await _conn.request(
          'Transaction', 'DELETE', params.isNotEmpty ? params : null);
    }
  }
}

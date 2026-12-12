/// What kind of approval a [TokenAllowance] is.
enum TokenAllowanceKind {
  /// ERC-20 `approve(spender, amount)`.
  erc20('erc20'),

  /// ERC-721 `setApprovalForAll(operator, true)`: every NFT of the collection.
  erc721ApprovalForAll('erc721-approvalForAll'),

  /// ERC-1155 `setApprovalForAll(operator, true)`: every token id.
  erc1155ApprovalForAll('erc1155-approvalForAll'),

  /// A Uniswap Permit2 sub-allowance (`allowance(owner, token, spender)` on
  /// the Permit2 contract). Only reported while the token itself approves
  /// Permit2.
  permit2('permit2'),

  /// A kind this client version does not know.
  unknown('');

  /// The wire value (`kind` in `Token:allowances`, `Kind` in
  /// `Token:buildRevoke`).
  final String wire;

  const TokenAllowanceKind(this.wire);

  static TokenAllowanceKind fromWire(String? s) => TokenAllowanceKind.values
      .firstWhere((k) => k.wire == s && k != unknown, orElse: () => unknown);

  /// True for the approvalForAll kinds (whole NFT collections).
  bool get isForAll =>
      this == erc721ApprovalForAll || this == erc1155ApprovalForAll;
}

/// One approval still in force, from `Token:allowances`. Every entry was read
/// live from the chain; revoked and expired approvals are not listed.
class TokenAllowance {
  /// Token (or NFT collection) contract, EIP-55.
  final String token;

  /// Token symbol (curated list, else `symbol()`); may be empty.
  final String symbol;

  /// Token decimals (ERC-20 and Permit2; 0 for NFT collections).
  final int decimals;

  /// The approved spender / operator, EIP-55.
  final String spender;

  /// Known name of the spender (curated contract registry, e.g.
  /// `"Uniswap: Permit2"`); empty when unknown. An unknown spender with an
  /// unlimited allowance is the case to flag.
  final String spenderLabel;

  final TokenAllowanceKind kind;

  /// Raw allowance (base units, decimal string). Empty for approvalForAll.
  final String allowance;

  /// Decimal-scaled allowance (`"1.5"`), or `"unlimited"`, or `"all"` for
  /// approvalForAll.
  final String allowanceFormatted;

  /// ERC-20: allowance ≥ 2^255. Permit2: the uint160 maximum.
  /// approvalForAll: always true.
  final bool unlimited;

  /// Permit2 only: Unix time (seconds) the sub-allowance expires.
  final int? expiration;

  const TokenAllowance({
    required this.token,
    required this.symbol,
    required this.decimals,
    required this.spender,
    required this.spenderLabel,
    required this.kind,
    required this.allowance,
    required this.allowanceFormatted,
    required this.unlimited,
    this.expiration,
  });

  factory TokenAllowance.fromJson(Map<String, dynamic> json) => TokenAllowance(
        token: (json['token'] as String?) ?? '',
        symbol: (json['symbol'] as String?) ?? '',
        decimals: (json['decimals'] as num?)?.toInt() ?? 0,
        spender: (json['spender'] as String?) ?? '',
        spenderLabel: (json['spenderLabel'] as String?) ?? '',
        kind: TokenAllowanceKind.fromWire(json['kind'] as String?),
        allowance: (json['allowance'] as String?) ?? '',
        allowanceFormatted: (json['allowanceFormatted'] as String?) ?? '',
        unlimited: json['unlimited'] == true,
        expiration: (json['expiration'] as num?)?.toInt(),
      );

  /// Raw allowance as a BigInt (null for approvalForAll).
  BigInt? get rawAllowance =>
      allowance.isEmpty ? null : BigInt.tryParse(allowance);

  @override
  String toString() =>
      'TokenAllowance(${kind.wire} $symbol $token -> $spender: $allowanceFormatted)';
}

/// How far a `Token:allowances` log scan got.
class TokenAllowanceScan {
  final int fromBlock;

  /// Last block scanned; null when no range could be read.
  final int? toBlock;
  final int headBlock;

  /// True when the scan reached the chain head without error.
  final bool complete;

  /// Where to continue (`fromBlock:` on the next call) when not complete.
  final int? nextFromBlock;

  /// The node's last error when the scan stopped early.
  final String? error;
  final int logCalls;
  final int pairsChecked;

  /// Candidate pairs past the per-call cap, not checked this time.
  final int pairsSkipped;

  /// Pairs whose live read failed (kept for the next call).
  final int unreadable;

  const TokenAllowanceScan({
    required this.fromBlock,
    this.toBlock,
    required this.headBlock,
    required this.complete,
    this.nextFromBlock,
    this.error,
    this.logCalls = 0,
    this.pairsChecked = 0,
    this.pairsSkipped = 0,
    this.unreadable = 0,
  });

  factory TokenAllowanceScan.fromJson(Map<String, dynamic> json) =>
      TokenAllowanceScan(
        fromBlock: (json['fromBlock'] as num?)?.toInt() ?? 0,
        toBlock: (json['toBlock'] as num?)?.toInt(),
        headBlock: (json['headBlock'] as num?)?.toInt() ?? 0,
        complete: json['complete'] == true,
        nextFromBlock: (json['nextFromBlock'] as num?)?.toInt(),
        error: json['error'] as String?,
        logCalls: (json['logCalls'] as num?)?.toInt() ?? 0,
        pairsChecked: (json['pairsChecked'] as num?)?.toInt() ?? 0,
        pairsSkipped: (json['pairsSkipped'] as num?)?.toInt() ?? 0,
        unreadable: (json['unreadable'] as num?)?.toInt() ?? 0,
      );
}

/// The result of `Token:allowances`.
class TokenAllowances {
  /// Owner address, EIP-55.
  final String owner;

  /// Network id the scan ran on.
  final String network;
  final String chainId;
  final List<TokenAllowance> approvals;
  final TokenAllowanceScan scan;

  const TokenAllowances({
    required this.owner,
    required this.network,
    required this.chainId,
    required this.approvals,
    required this.scan,
  });

  factory TokenAllowances.fromJson(Map<String, dynamic> json) =>
      TokenAllowances(
        owner: (json['owner'] as String?) ?? '',
        network: (json['network'] as String?) ?? '',
        chainId: '${json['chainId'] ?? ''}',
        approvals: ((json['approvals'] as List?) ?? const [])
            .map((e) => TokenAllowance.fromJson(e as Map<String, dynamic>))
            .toList(),
        scan: TokenAllowanceScan.fromJson(
            (json['scan'] as Map?)?.cast<String, dynamic>() ?? const {}),
      );
}

/// An unsigned revoke transaction from `Token:buildRevoke`. Pass
/// [transaction] as `Transaction` to `Transaction:signAndSend`, or to
/// `Account:signAndSendTransaction` with the account id; nonce, gas and fees
/// are filled there.
class RevokeTransaction {
  final TokenAllowanceKind kind;
  final String token;
  final String spender;
  final String spenderLabel;

  /// Account id and address of the owner.
  final String account;
  final String from;
  final String network;
  final int chainId;

  /// Contract called: the token, or Permit2 for a Permit2 revoke.
  final String to;

  /// Calldata (`0x…`).
  final String data;

  /// `{type: "evm", from, to, value: "0", data, network, chainId}`.
  final Map<String, dynamic> transaction;

  const RevokeTransaction({
    required this.kind,
    required this.token,
    required this.spender,
    required this.spenderLabel,
    required this.account,
    required this.from,
    required this.network,
    required this.chainId,
    required this.to,
    required this.data,
    required this.transaction,
  });

  factory RevokeTransaction.fromJson(Map<String, dynamic> json) =>
      RevokeTransaction(
        kind: TokenAllowanceKind.fromWire(json['kind'] as String?),
        token: (json['token'] as String?) ?? '',
        spender: (json['spender'] as String?) ?? '',
        spenderLabel: (json['spenderLabel'] as String?) ?? '',
        account: (json['account'] as String?) ?? '',
        from: (json['from'] as String?) ?? '',
        network: (json['network'] as String?) ?? '',
        chainId: (json['chainId'] as num?)?.toInt() ?? 0,
        to: (json['to'] as String?) ?? '',
        data: (json['data'] as String?) ?? '',
        transaction:
            (json['transaction'] as Map?)?.cast<String, dynamic>() ?? const {},
      );
}

import '../client/transport.dart';
import '../models/curated_token.dart';
import '../models/token.dart';
import '../models/token_allowance.dart';

/// Token CRUD and discovery.
class TokenApi {
  final Transport _conn;

  TokenApi(this._conn);

  /// List all registered tokens. Searchable by Name, Symbol, Address, Type.
  Future<List<Token>> list({String? search}) async {
    final params = <String, dynamic>{};
    if (search != null) params['search'] = search;
    final data =
        await _conn.request('Token', 'GET', params.isNotEmpty ? params : null);
    if (data == null) return [];
    return (data as List)
        .map((e) => Token.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  /// Get a token by ID.
  Future<Token> get(String id) async {
    final data = await _conn.request('Token/$id', 'GET');
    return Token.fromJson(data as Map<String, dynamic>);
  }

  /// Register a custom token.
  Future<Token> create({
    required String name,
    required String symbol,
    required String address,
    required int decimals,
    required String network,
    String? type,
    String? logo,
    String? memo,
  }) async {
    final data = await _conn.request('Token', 'POST', {
      'Name': name,
      'Symbol': symbol,
      'Address': address,
      'Decimals': decimals,
      'Network': network,
      if (type != null) 'Type': type,
      if (logo != null) 'Logo': logo,
      if (memo != null) 'Memo': memo,
    });
    return Token.fromJson(data as Map<String, dynamic>);
  }

  /// Update a token. Only non-null fields are sent.
  Future<Token> update(
    String id, {
    String? name,
    String? symbol,
    int? decimals,
    String? type,
    String? logo,
    String? memo,
  }) async {
    final fields = <String, dynamic>{};
    if (name != null) fields['Name'] = name;
    if (symbol != null) fields['Symbol'] = symbol;
    if (decimals != null) fields['Decimals'] = decimals;
    if (type != null) fields['Type'] = type;
    if (logo != null) fields['Logo'] = logo;
    if (memo != null) fields['Memo'] = memo;
    final data = await _conn.request('Token/$id', 'PATCH', fields);
    return Token.fromJson(data as Map<String, dynamic>);
  }

  /// Delete a token.
  Future<void> delete(String id) async {
    await _conn.request('Token/$id', 'DELETE');
  }

  /// Auto-detect token metadata from on-chain data.
  Future<DiscoveredToken> discover({
    required String network,
    required String address,
  }) async {
    final data = await _conn.request('Token:discoverToken', 'POST', {
      'Network': network,
      'Address': address,
    });
    return DiscoveredToken.fromJson(data as Map<String, dynamic>);
  }

  /// Returns the vetted list of well-known tokens for [network], the
  /// canonical `"<type>.<chainId>"` form used by `Asset.network`
  /// (e.g. `"evm.1"`, `"solana.mainnet"`).
  ///
  /// Purely local — no RPC. Backed by an embedded per-chain list
  /// (Uniswap default list for EVM, Jupiter verified list for
  /// Solana, plus hand-curated overlays like $ChiefPussy) refreshed
  /// at libwallet release time.
  ///
  /// Use this to:
  /// - populate a "swap to X" dropdown without making the user
  ///   paste a contract address,
  /// - map an unrecognized SPL mint / ERC-20 contract in the user's
  ///   balances back to its `symbol` + `logoURI` + `tags`.
  ///
  /// Sorted by the libwallet side: stablecoins first, then wrapped
  /// natives, then alphabetical by symbol — same default grouping
  /// most wallet UIs use.
  Future<List<CuratedToken>> listCurated(String network) async {
    final data = await _conn.request('Token:listCurated', 'POST', {
      'Network': network,
    });
    if (data is! List) return const [];
    return data
        .map((e) => CuratedToken.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  /// Lists the approvals [account] (an EVM account id; or [address] for any
  /// owner) has granted on [network] (a network id or `"evm.<chainId>"`; or
  /// [chainId]) that are still in force: ERC-20 allowances, ERC-721 / ERC-1155
  /// approvalForAll and Uniswap Permit2 sub-allowances.
  ///
  /// Candidates come from the owner's `Approval` / `ApprovalForAll` logs
  /// (chunked `eth_getLogs`), then each is read live. libwallet keeps a
  /// per-account cursor: the first call scans the latest [maxBlocks] blocks
  /// (default 2,000,000), later calls only the new ones. To reach older
  /// history pass [fromBlock] (e.g. 0) and continue from
  /// `scan.nextFromBlock` while `scan.complete` is false. [spenders] adds
  /// spenders to check on every token seen; [chunkSize] is the first log
  /// range (default 50,000, halved when the node refuses it).
  ///
  /// Privacy: the log query names the owner's address to the RPC node.
  Future<TokenAllowances> allowances({
    String? account,
    String? address,
    String? network,
    int? chainId,
    int? fromBlock,
    int? maxBlocks,
    int? chunkSize,
    List<String>? spenders,
    String? rpc,
  }) async {
    final data = await _conn.request('Token:allowances', 'POST', {
      if (account != null) 'Account': account,
      if (address != null) 'Address': address,
      if (network != null) 'Network': network,
      if (chainId != null) 'ChainId': chainId,
      if (fromBlock != null) 'FromBlock': fromBlock,
      if (maxBlocks != null) 'MaxBlocks': maxBlocks,
      if (chunkSize != null) 'ChunkSize': chunkSize,
      if (spenders != null) 'Spenders': spenders,
      if (rpc != null) 'RPC': rpc,
    });
    return TokenAllowances.fromJson(data as Map<String, dynamic>);
  }

  /// Builds (does not sign) the transaction revoking one approval:
  /// `approve(spender, 0)`, `setApprovalForAll(spender, false)` or Permit2
  /// `approve(token, spender, 0, 0)`. Sign and send
  /// [RevokeTransaction.transaction] with `Transaction:signAndSend` or
  /// `Account:signAndSendTransaction`.
  Future<RevokeTransaction> buildRevoke({
    required String account,
    required String token,
    required String spender,
    required TokenAllowanceKind kind,
    String? network,
    int? chainId,
  }) async {
    final data = await _conn.request('Token:buildRevoke', 'POST', {
      'Account': account,
      'Token': token,
      'Spender': spender,
      'Kind': kind.wire,
      if (network != null) 'Network': network,
      if (chainId != null) 'ChainId': chainId,
    });
    return RevokeTransaction.fromJson(data as Map<String, dynamic>);
  }

  /// Convenience: [buildRevoke] for an entry of [allowances].
  Future<RevokeTransaction> buildRevokeFor(
    String account,
    TokenAllowance allowance, {
    String? network,
  }) =>
      buildRevoke(
        account: account,
        token: allowance.token,
        spender: allowance.spender,
        kind: allowance.kind,
        network: network,
      );
}

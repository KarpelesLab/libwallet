import '../client/transport.dart';
import '../models/name_resolution.dart';

/// ENS (`.eth`) and SNS (`.sol`) name resolution.
class NameApi {
  final Transport _conn;

  NameApi(this._conn);

  /// Resolve an ENS or SNS name to an on-chain address.
  ///
  /// Names ending in `.sol` are resolved via SNS on Solana mainnet, others
  /// via ENS on Ethereum mainnet. [rpc] overrides the stored Ethereum /
  /// Solana mainnet endpoint. Names that do not normalize (homographs,
  /// invisible characters) are refused. Native builds only.
  Future<NameResolution> resolve(String name, {String? rpc}) async {
    final data = await _conn.request('Names:resolve', 'POST', {
      'Name': name,
      if (rpc != null) 'RPC': rpc,
    });
    return NameResolution.fromJson(data as Map<String, dynamic>);
  }

  /// The primary name of [address]: ENS for EVM addresses, the SNS primary
  /// domain for Solana ones. A name is returned only when it resolves back
  /// to [address]; see [ReverseName.status]. [chain] (`evm` / `solana`) is
  /// guessed from the address when omitted; [rpc] overrides the stored
  /// Ethereum / Solana mainnet endpoint. Native builds only.
  Future<ReverseName> reverse(
    String address, {
    String? chain,
    String? rpc,
  }) async {
    final data = await _conn.request('Names:reverse', 'POST', {
      'Address': address,
      if (chain != null) 'Chain': chain,
      if (rpc != null) 'RPC': rpc,
    });
    return ReverseName.fromJson(data as Map<String, dynamic>);
  }
}

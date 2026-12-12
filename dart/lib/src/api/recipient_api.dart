import '../client/transport.dart';
import '../models/recipient_check.dart';

/// Recipient checks before a send: contact, own account, past sends,
/// first-time recipient, lookalikes of known addresses (address poisoning)
/// and a host-managed denylist. Local only (no network). The same results
/// appear as `Transaction:simulate` warnings for the transaction's payee.
class RecipientApi {
  final Transport _conn;

  RecipientApi(this._conn);

  /// Check [address]. The chain is [chain] (`evm`, `bitcoin`, `solana`,
  /// `tron`), else that of [network], else that of [account], else guessed
  /// from the address. [account] (id or address) limits `sentCount` to
  /// that account's sends.
  Future<RecipientCheck> check(
    String address, {
    String? chain,
    String? network,
    String? account,
  }) async {
    final data = await _conn.request('Recipient:check', 'POST', {
      'Address': address,
      if (chain != null) 'Chain': chain,
      if (network != null) 'Network': network,
      if (account != null) 'Account': account,
    });
    return RecipientCheck.fromJson(data as Map<String, dynamic>);
  }

  /// Replace the denylist of known-malicious addresses (or, with [append],
  /// add to it). [labels] optionally gives a reason per address, shown with
  /// the warning. The list is stored in the wallet database; load it again
  /// whenever your source updates. Returns the number of entries listed.
  Future<int> setDenylist(
    List<String> addresses, {
    Map<String, String> labels = const {},
    bool append = false,
  }) async {
    final data = await _conn.request('Recipient:setDenylist', 'POST', {
      'Addresses': [
        for (final a in addresses)
          if (labels[a] != null) {'Address': a, 'Label': labels[a]} else a,
      ],
      'Append': append,
    });
    return ((data as Map<String, dynamic>)['count'] as num).toInt();
  }

  /// Number of addresses on the denylist.
  Future<int> denylistCount() async {
    final data = await _conn.request('Recipient:denylist', 'GET');
    return ((data as Map<String, dynamic>)['count'] as num).toInt();
  }
}

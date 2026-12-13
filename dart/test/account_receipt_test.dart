import 'dart:typed_data';

import 'package:libwallet/libwallet.dart';
import 'package:test/test.dart';

class _Node implements Transport {
  int calls = 0;

  @override
  Future<dynamic> request(String path, String verb,
      [Map<String, dynamic>? params]) async {
    expect(path, 'Account/me:signAndSendTransaction');
    expect(verb, 'POST');
    calls++;
    final solana = params!['Transaction'] is String;
    if (!solana) expect(params['Network'], 'bitcoin.bitcoin');
    return {
      if (solana) 'signature': 'sig' else 'txid': 'hash',
      'raw': solana ? '111' : '0x0000',
      'rawEncoding': solana ? 'base58' : 'hex',
      'persistenceWarning': 'History not saved.',
    };
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  test('Solana receipt exposes the warning without another broadcast',
      () async {
    final node = _Node();
    final api = AccountApi(node);
    final tx = Uint8List(3);
    final receipt = await api
        .signAndSendTransactionWithReceipt('me', transaction: tx, keys: []);
    expect(receipt.id, 'sig');
    expect(receipt.rawEncoding, 'base58');
    expect(receipt.persistenceWarning, 'History not saved.');
    expect(node.calls, 1);
    expect(await api.signAndSendTransaction('me', transaction: tx, keys: []),
        'sig');
    expect(node.calls, 2);
  });

  test('Bitcoin receipt preserves the reviewed plan and broadcast ID',
      () async {
    final node = _Node();
    final api = AccountApi(node);
    final plan = PreparedBitcoinTransaction.fromJson(
        {'Transaction': <String, dynamic>{}});
    final receipt = await api.signAndSendPreparedWithReceipt('me',
        prepared: plan, network: 'bitcoin.bitcoin', keys: []);
    expect(receipt.id, 'hash');
    expect(receipt.raw, '0x0000');
    expect(receipt.rawEncoding, 'hex');
    expect(receipt.persistenceWarning, 'History not saved.');
    expect(node.calls, 1);
    expect(
        await api.signAndSendPrepared('me',
            prepared: plan, network: 'bitcoin.bitcoin', keys: []),
        'hash');
    expect(node.calls, 2);
  });
}

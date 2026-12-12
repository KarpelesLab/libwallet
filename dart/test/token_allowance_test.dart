import 'package:test/test.dart';
import 'package:libwallet/libwallet.dart';

void main() {
  group('TokenAllowances', () {
    test('parses approvals and the scan', () {
      final r = TokenAllowances.fromJson({
        'owner': '0x1111111111111111111111111111111111111111',
        'network': 'net-abc',
        'chainId': '1',
        'approvals': [
          {
            'token': '0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa',
            'symbol': 'TKA',
            'decimals': 18,
            'spender': '0x5151515151515151515151515151515151515151',
            'spenderLabel': '',
            'kind': 'erc20',
            'allowance': '1500000000000000000',
            'allowanceFormatted': '1.5',
            'unlimited': false,
          },
          {
            'token': '0xcCCCcCCCCCcccccCCCCCcCCCCCCCcCCCCccCCCcc',
            'symbol': 'NFT',
            'decimals': 0,
            'spender': '0x0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e',
            'spenderLabel': 'OpenSea: Seaport',
            'kind': 'erc721-approvalForAll',
            'allowance': '',
            'allowanceFormatted': 'all',
            'unlimited': true,
          },
          {
            'token': '0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB',
            'symbol': 'TKB',
            'decimals': 6,
            'spender': '0x6666666666666666666666666666666666666666',
            'spenderLabel': '',
            'kind': 'permit2',
            'allowance': '1000',
            'allowanceFormatted': '0.001',
            'unlimited': false,
            'expiration': 1700003600,
          },
        ],
        'scan': {
          'fromBlock': 0,
          'toBlock': 399,
          'headBlock': 1000,
          'complete': false,
          'nextFromBlock': 400,
          'error': null,
          'logCalls': 2,
          'pairsChecked': 3,
          'pairsSkipped': 0,
          'unreadable': 0,
        },
      });
      expect(r.approvals, hasLength(3));
      expect(r.approvals[0].kind, TokenAllowanceKind.erc20);
      expect(r.approvals[0].rawAllowance, BigInt.parse('1500000000000000000'));
      expect(r.approvals[1].kind.isForAll, isTrue);
      expect(r.approvals[1].rawAllowance, isNull);
      expect(r.approvals[2].kind, TokenAllowanceKind.permit2);
      expect(r.approvals[2].expiration, 1700003600);
      expect(r.scan.complete, isFalse);
      expect(r.scan.nextFromBlock, 400);
      expect(r.scan.toBlock, 399);
    });

    test('unknown kinds do not throw', () {
      expect(
          TokenAllowanceKind.fromWire('erc9999'), TokenAllowanceKind.unknown);
      expect(TokenAllowanceKind.fromWire(''), TokenAllowanceKind.unknown);
    });
  });

  test('RevokeTransaction parses', () {
    final t = RevokeTransaction.fromJson({
      'kind': 'permit2',
      'token': '0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa',
      'spender': '0x5151515151515151515151515151515151515151',
      'spenderLabel': '',
      'account': 'acct-1',
      'from': '0x1111111111111111111111111111111111111111',
      'network': 'net-abc',
      'chainId': 137,
      'to': '0x000000000022D473030F116dDEE9F6B43aC78BA3',
      'data': '0x87517c45',
      'transaction': {'type': 'evm', 'from': 'acct-1', 'value': '0'},
    });
    expect(t.kind, TokenAllowanceKind.permit2);
    expect(t.chainId, 137);
    expect(t.transaction['type'], 'evm');
  });
}

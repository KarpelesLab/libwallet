import 'package:test/test.dart';
import 'package:libwallet/src/client/response.dart';

void main() {
  group('LibwalletResponse', () {
    test('parses success response', () {
      final resp = LibwalletResponse.fromJson({
        'query_id': 'q_0',
        'result': 'success',
        'status': 'success',
        'data': {'Id': 'wlt-abc123'},
        'time': 0.042,
      });
      expect(resp.isSuccess, true);
      expect(resp.isError, false);
      expect(resp.isProgress, false);
      expect(resp.queryId, 'q_0');
      expect((resp.data as Map)['Id'], 'wlt-abc123');
    });

    test('parses error response', () {
      final resp = LibwalletResponse.fromJson({
        'query_id': 'q_1',
        'result': 'error',
        'error': 'insufficient balance',
        'code': 400,
      });
      expect(resp.isError, true);
      expect(resp.isSuccess, false);
      expect(resp.error, 'insufficient balance');
      expect(resp.code, 400);
    });

    test('carries the details of a security refusal', () {
      final resp = LibwalletResponse.fromJson({
        'result': 'error',
        'error': 'security_refused: okx solana tx: refusing to sign: a SOL '
            'transfer from the wallet to an account that is not its own',
        'code': 403,
        'details': {
          'kind': 'security_refusal',
          'rule': 'solana.sol_transfer_foreign',
          'libwallet': '0.5.19',
          'lamports': 849349824,
          'transaction': 'AQAB',
        },
      });
      final e = LibwalletException.fromResponse(resp);
      expect(e.isSecurityRefusal, true);
      expect(e.rule, 'solana.sol_transfer_foreign');
      expect(e.details!['lamports'], 849349824);
      final report = e.supportReport;
      expect(report, contains('Error: security_refused:'));
      expect(report, contains('Code: 403'));
      expect(report, contains('Rule: solana.sol_transfer_foreign'));
      expect(report, contains('"transaction": "AQAB"'));
    });

    test('an ordinary error is not a security refusal', () {
      final e = LibwalletException.fromResponse(LibwalletResponse.fromJson({
        'result': 'error',
        'error': 'insufficient balance',
        'code': 400,
      }));
      expect(e.isSecurityRefusal, false);
      expect(e.rule, isNull);
      expect(e.details, isNull);
      expect(e.supportReport,
          'libwallet error report\nError: insufficient balance\nCode: 400');
    });

    test('parses progress response', () {
      final resp = LibwalletResponse.fromJson({
        'query_id': 'q_2',
        'result': 'progress',
        'data': {'count': 6, 'running': 3},
      });
      expect(resp.isProgress, true);
      expect(resp.isSuccess, false);
    });

    test('parses event', () {
      final resp = LibwalletResponse.fromJson({
        'result': 'event',
        'event': 'request',
        'data': {'request_id': 'req-123'},
      });
      expect(resp.isEvent, true);
      expect(resp.queryId, isNull);
    });
  });

  group('LibwalletException', () {
    test('fromResponse creates exception', () {
      final resp = LibwalletResponse.fromJson({
        'query_id': 'q_1',
        'result': 'error',
        'error': 'wrong password',
        'code': 403,
      });
      final ex = LibwalletException.fromResponse(resp);
      expect(ex.message, 'wrong password');
      expect(ex.code, '403');
      expect(ex.toString(), contains('wrong password'));
    });
  });

  group('ProgressOr', () {
    test('Progress holds a fraction', () {
      const p = Progress<String>(0.42);
      expect(p.fraction, closeTo(0.42, 0.001));
    });

    test('Complete holds value', () {
      const c = Complete<String>('done');
      expect(c.value, 'done');
    });

    test('pattern matching works', () {
      ProgressOr<int> event = const Complete(42);
      switch (event) {
        case Progress():
          fail('Should be Complete');
        case Complete(:final value):
          expect(value, 42);
      }

      const event2 = Progress<int>(0.5);
      expect(event2.fraction, closeTo(0.5, 0.001));
    });
  });
}

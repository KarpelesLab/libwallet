import 'package:libwallet/libwallet.dart';
import 'package:test/test.dart';

void main() {
  test('send and stored row decode to the same wire bytes', () {
    final sent = Transaction.fromJson({
      'raw': '0x02f86c',
      'rawEncoding': 'hex',
      'hash': '0xabc',
      'persistenceWarning': 'history unavailable',
    });
    final stored = Transaction.fromJson({
      'raw': 'Avhs',
      'rawEncoding': 'base64',
      'created': '2026-12-13T00:00:00.123456789Z',
      'cursor': '2026-12-13T00:00:00.123456789Z|tx-a',
    });
    expect(sent.rawBytes, [2, 248, 108]);
    expect(stored.rawBytes, sent.rawBytes);
    expect(sent.hash, '0xabc');
    expect(sent.persistenceWarning, 'history unavailable');
    expect(stored.persistenceWarning, isNull);
    expect(stored.cursor, '2026-12-13T00:00:00.123456789Z|tx-a');
  });

  test('wire encoding overrides prefix and supports older untagged data', () {
    Transaction decode(String raw, [String? encoding]) =>
        Transaction.fromJson({'raw': raw, 'rawEncoding': encoding});

    expect(decode('0x00', 'base64').rawBytes, [211, 29, 52]);
    expect(decode('0x00').rawBytes, [0]);
    expect(decode('Avhs').rawBytes, [2, 248, 108]);
    expect(decode('').rawBytes, isNull);
    expect(() => decode('0x1').rawBytes, throwsFormatException);
    expect(() => decode('0x-X').rawBytes, throwsFormatException);
    expect(() => decode('Avhs', 'other').rawBytes, throwsFormatException);
  });
}

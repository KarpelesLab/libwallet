import 'package:libwallet/libwallet.dart';
import 'package:test/test.dart';

void main() {
  test('Token-2022 fee is separate from SOL in review and signing', () {
    final preview = {
      'chain': 'solana',
      'type': 'transfer',
      'valid': true,
      'willRevert': false,
      'amount': {'v': '10001', 'e': 6},
      'fee': {'v': '12200', 'e': 9},
      'transferFee': {'v': '51', 'e': 6},
      'recipientAmount': {'v': '9950', 'e': 6},
      'computeUnitLimit': 7200,
      'computeUnitPrice': 1000000,
    };
    final sim = TransactionSimulation.fromJson(preview);
    final validated = TransactionValidation.fromJson(preview);
    expect(sim.fee, Amount(BigInt.from(12200), 9));
    expect(sim.transferFee, Amount(BigInt.from(51), 6));
    expect(sim.recipientAmount, Amount(BigInt.from(9950), 6));
    expect(sim.transferFee, validated.transferFee);
    expect(sim.recipientAmount, validated.recipientAmount);
    expect(sim.computeUnitLimit, validated.computeUnitLimit);
    expect(sim.computeUnitPrice, validated.computeUnitPrice);

    final send = UnsignedTransaction(
      type: 'transfer',
      to: 'owner',
      asset: 'solana.mainnet.mint',
      amount: validated.transaction.amount,
      transferFee: validated.transferFee,
      computeUnitLimit: sim.computeUnitLimit,
      computeUnitPrice: sim.computeUnitPrice,
    ).withKeys([]).toJson();
    expect(send['transferFee'], Amount(BigInt.from(51), 6).toJson());
    expect(send['amount'], Amount(BigInt.from(10001), 6).toJson());
    expect(send['computeUnitLimit'], 7200);
    expect(send['computeUnitPrice'], 1000000);
    expect(send, isNot(contains('recipientAmount')));
  });
}

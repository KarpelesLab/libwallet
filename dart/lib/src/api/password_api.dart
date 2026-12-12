import '../client/transport.dart';
import '../models/password_check.dart';

/// The password policy for new passwords.
class PasswordApi {
  final Transport _conn;

  PasswordApi(this._conn);

  /// Check a candidate NEW password against the policy enforced on new
  /// `Password` shares, vault entries and the web vault: at least 8
  /// characters, not a common password (or one with a few characters added
  /// or swapped), no repeats, sequences or keyboard walks, not built on
  /// [context]. Put the wallet name, the user's email and the like in
  /// [context]. Local only; call it as the user types and show
  /// [PasswordCheck.reasons].
  Future<PasswordCheck> check(
    String password, {
    List<String> context = const [],
  }) async {
    final data = await _conn.request('Password:check', 'POST', {
      'Password': password,
      if (context.isNotEmpty) 'Context': context,
    });
    return PasswordCheck.fromJson(data as Map<String, dynamic>);
  }
}
